use crate::auth::{AuthUser, SseAuthUser};
use crate::db::{connect_db, SeverityCounts};
use crate::error::AppError;
use crate::state::{AppState, SbomTask, TaskUpdateEvent};
use axum::extract::{Multipart, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::Json;
use nanoid::nanoid;
use serde::{Deserialize, Deserializer, Serialize};
use std::convert::Infallible;
use std::sync::Arc;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

pub const MAX_UPLOAD_BYTES: usize = 50 * 1024 * 1024; // 50 MiB

#[derive(Serialize)]
pub struct Task {
    pub id: String,
    pub data: String,
    pub status: String,
    pub error_message: Option<String>,
}

#[derive(Serialize)]
pub struct TaskItem {
    pub id: String,
    pub project: String,
    pub is_prod: bool,
    pub vuln_count: usize,
    pub severities: SeverityCounts,
    pub status: String,
    pub error_message: Option<String>,
    pub created_at: String,
}

fn deserialize_prod<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt.as_deref() {
        Some("true") | Some("") => Ok(Some(true)),
        _ => Ok(Some(false)),
    }
}

#[derive(Deserialize)]
pub struct UploadParams {
    pub project: String,
    #[serde(default, deserialize_with = "deserialize_prod")]
    pub prod: Option<bool>,
}

async fn ensure_project_access(
    conn: &libsql::Connection,
    user_id: i64,
    project_public_id: &str,
) -> Result<(), AppError> {
    let mut rows = conn
        .query(
            "SELECT 1
             FROM projects p
             JOIN user_projects up ON p.id = up.project_id
             WHERE up.user_id = ?1 AND p.public_id = ?2;",
            libsql::params![user_id, project_public_id.to_string()],
        )
        .await?;

    if rows.next().await?.is_none() {
        return Err(AppError::not_found("Project not found"));
    }

    Ok(())
}

pub async fn get_task(
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, AppError> {
    let conn = connect_db(&state.db).await?;
    let mut rows = conn
        .query(
            "SELECT t.public_id, t.data, COALESCE(t.status, 'COMPLETED'), t.error_message
             FROM tasks t
             JOIN projects p ON t.project = p.public_id
             JOIN user_projects up ON p.id = up.project_id
             WHERE up.user_id = ?1 AND t.public_id = ?2;",
            libsql::params![user.user_id, id],
        )
        .await?;

    let row = rows
        .next()
        .await?
        .ok_or_else(|| AppError::not_found("Task not found"))?;

    let local_task = Task {
        id: row.get(0).unwrap_or_default(),
        data: row.get(1).unwrap_or_default(),
        status: row.get(2).unwrap_or_else(|_| "COMPLETED".to_string()),
        error_message: row.get(3).ok(),
    };

    Ok((StatusCode::OK, Json(local_task)))
}

pub async fn project_tasks(
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, AppError> {
    let conn = connect_db(&state.db).await?;
    ensure_project_access(&conn, user.user_id, &id).await?;

    let mut rows = conn
        .query(
            "SELECT t.public_id,
                    p.prod_task,
                    COALESCE(t.created_at, 'N/A'),
                    COALESCE(t.status, 'COMPLETED'),
                    t.error_message,
                    COALESCE(t.vuln_count, 0),
                    COALESCE(t.critical_count, 0),
                    COALESCE(t.high_count, 0),
                    COALESCE(t.medium_count, 0),
                    COALESCE(t.low_count, 0)
             FROM tasks t
             JOIN projects p ON t.project = p.public_id
             WHERE p.public_id = ?1
             ORDER BY t.id DESC;",
            [id.clone()],
        )
        .await?;

    let mut task_items = Vec::new();
    while let Some(row) = rows.next().await? {
        let public_id: String = row.get(0).unwrap_or_default();
        let prod_task: Option<String> = row.get(1).ok();
        let created_at: String = row.get(2).unwrap_or_else(|_| "Just now".to_string());
        let status: String = row.get(3).unwrap_or_else(|_| "COMPLETED".to_string());
        let error_message: Option<String> = row.get(4).ok();
        let vuln_count: i64 = row.get(5).unwrap_or(0);
        let critical: i64 = row.get(6).unwrap_or(0);
        let high: i64 = row.get(7).unwrap_or(0);
        let medium: i64 = row.get(8).unwrap_or(0);
        let low: i64 = row.get(9).unwrap_or(0);

        let is_prod = prod_task.as_deref() == Some(&public_id);

        task_items.push(TaskItem {
            id: public_id,
            project: id.clone(),
            is_prod,
            vuln_count: vuln_count.max(0) as usize,
            severities: SeverityCounts {
                critical: critical.max(0) as usize,
                high: high.max(0) as usize,
                medium: medium.max(0) as usize,
                low: low.max(0) as usize,
            },
            status,
            error_message,
            created_at,
        });
    }

    Ok((StatusCode::OK, Json(task_items)))
}

pub async fn project_events(
    SseAuthUser(user): SseAuthUser,
    Path(project_id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>>, AppError> {
    let conn = connect_db(&state.db).await?;
    ensure_project_access(&conn, user.user_id, &project_id).await?;

    let rx = state.tx_events.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(move |res| match res {
        Ok(evt) if evt.project_id == project_id => {
            let json_data = serde_json::to_string(&evt).unwrap_or_default();
            Some(Ok(Event::default().event("task_update").data(json_data)))
        }
        _ => None,
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

pub async fn upload_sbom(
    AuthUser(user): AuthUser,
    Query(params): Query<UploadParams>,
    State(state): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> Result<impl IntoResponse, AppError> {
    let conn = connect_db(&state.db).await?;
    ensure_project_access(&conn, user.user_id, &params.project).await?;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::bad_request(format!("Invalid multipart payload: {}", e)))?
    {
        if field.name() != Some("sbom") {
            continue;
        }

        if field.file_name().is_none() {
            continue;
        }

        let data = field
            .bytes()
            .await
            .map_err(|_| AppError::bad_request("Failed to read upload payload"))?;

        if data.is_empty() {
            return Err(AppError::bad_request("Uploaded SBOM file is empty"));
        }

        if data.len() > MAX_UPLOAD_BYTES {
            return Err(AppError::bad_request("SBOM file exceeds 50 MB size limit"));
        }

        let id = nanoid!();
        let file_path = state.save_location.join(format!("{}-sbom.json", id));

        tokio::fs::create_dir_all(&state.save_location)
            .await
            .map_err(|e| AppError::internal(format!("Failed to create SBOM directory: {}", e)))?;

        tokio::fs::write(&file_path, &data)
            .await
            .map_err(|e| AppError::internal(format!("Failed to persist SBOM file: {}", e)))?;

        if let Err(e) = conn
            .execute(
                "INSERT INTO tasks (public_id, project, data, status, created_at)
                 VALUES (?1, ?2, '', 'PENDING', datetime('now'));",
                libsql::params![id.clone(), params.project.clone()],
            )
            .await
        {
            let _ = tokio::fs::remove_file(&file_path).await;
            return Err(AppError::from(e));
        }

        let sbom_task = SbomTask {
            project: params.project.clone(),
            production: params.prod.unwrap_or(false),
            task_id: id.clone(),
            file_path: file_path.clone(),
        };

        if let Err(err) = state.sender.try_send(sbom_task) {
            let _ = tokio::fs::remove_file(&file_path).await;
            let _ = conn
                .execute("DELETE FROM tasks WHERE public_id = ?1;", [id.clone()])
                .await;
            return match err {
                flume::TrySendError::Full(_) => Err(AppError::service_unavailable(
                    "Scan queue is full, please try again shortly",
                )),
                flume::TrySendError::Disconnected(_) => {
                    Err(AppError::internal("Scan worker is unavailable"))
                }
            };
        }

        let _ = state.tx_events.send(TaskUpdateEvent {
            project_id: params.project.clone(),
            task_id: id.clone(),
            status: "PENDING".to_string(),
        });

        let mut headers = HeaderMap::new();
        if let Ok(hv) = HeaderValue::from_str(&id) {
            headers.insert("X-Froosh-Task-Id", hv);
        }

        return Ok((StatusCode::ACCEPTED, headers));
    }

    Err(AppError::bad_request("No file uploaded"))
}
