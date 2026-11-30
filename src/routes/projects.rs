use crate::auth::AuthUser;
use crate::db::connect_db;
use crate::error::AppError;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use nanoid::nanoid;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Serialize)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub description: String,
    pub is_owner: bool,
}

#[derive(Deserialize)]
pub struct CreateProject {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Serialize)]
pub struct ProjectMember {
    pub email: String,
    pub name: String,
    pub is_owner: bool,
}

#[derive(Deserialize)]
pub struct AddMemberRequest {
    pub email: String,
}

pub async fn create_project(
    AuthUser(user): AuthUser,
    State(state): State<Arc<AppState>>,
    Json(payload): Json<CreateProject>,
) -> Result<impl IntoResponse, AppError> {
    let name = payload.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::bad_request("Project name is required"));
    }
    let description = payload.description.trim().to_string();

    let conn = connect_db(&state.db).await?;
    let tx = conn.transaction().await?;

    let public_id = nanoid!();

    tx.execute(
        "INSERT INTO projects (public_id, name, description, owner_id) VALUES (?1, ?2, ?3, ?4);",
        libsql::params![public_id.clone(), name.clone(), description.clone(), user.user_id],
    )
    .await?;

    tx.execute(
        "INSERT INTO user_projects (user_id, project_id)
         VALUES (?1, (SELECT id FROM projects WHERE public_id = ?2));",
        libsql::params![user.user_id, public_id.clone()],
    )
    .await?;

    tx.commit().await?;

    let mut headers = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(&public_id) {
        headers.insert("Location", hv);
    }

    Ok((
        StatusCode::CREATED,
        headers,
        Json(Project {
            id: public_id,
            name,
            description,
            is_owner: true,
        }),
    ))
}

pub async fn list_projects(
    AuthUser(user): AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, AppError> {
    let conn = connect_db(&state.db).await?;
    let mut rows = conn
        .query(
            "SELECT p.public_id, p.name, COALESCE(p.description, ''), p.owner_id
             FROM projects p
             JOIN user_projects up ON p.id = up.project_id
             WHERE up.user_id = ?1
             ORDER BY p.id DESC;",
            [user.user_id],
        )
        .await?;

    let mut local_projects = Vec::new();
    while let Some(row) = rows.next().await? {
        let owner_id: i64 = row.get(3).unwrap_or(0);
        local_projects.push(Project {
            id: row.get(0).unwrap_or_default(),
            name: row.get(1).unwrap_or_default(),
            description: row.get(2).unwrap_or_default(),
            is_owner: owner_id == user.user_id || user.is_admin,
        });
    }

    Ok((StatusCode::OK, Json(local_projects)))
}

pub async fn get_project(
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, AppError> {
    let conn = connect_db(&state.db).await?;
    let mut rows = conn
        .query(
            "SELECT p.public_id, p.name, COALESCE(p.description, ''), p.owner_id
             FROM projects p
             JOIN user_projects up ON p.id = up.project_id
             WHERE up.user_id = ?1 AND p.public_id = ?2;",
            libsql::params![user.user_id, id],
        )
        .await?;

    let row = rows
        .next()
        .await?
        .ok_or_else(|| AppError::not_found("Project not found"))?;

    let owner_id: i64 = row.get(3).unwrap_or(0);
    let local_project = Project {
        id: row.get(0).unwrap_or_default(),
        name: row.get(1).unwrap_or_default(),
        description: row.get(2).unwrap_or_default(),
        is_owner: owner_id == user.user_id || user.is_admin,
    };

    Ok((StatusCode::OK, Json(local_project)))
}

pub async fn remove_project(
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, AppError> {
    let conn = connect_db(&state.db).await?;

    let mut project_rows = conn
        .query(
            "SELECT owner_id FROM projects WHERE public_id = ?1;",
            [id.clone()],
        )
        .await?;
    let row = project_rows
        .next()
        .await?
        .ok_or_else(|| AppError::not_found("Project not found"))?;
    let owner_id: i64 = row.get(0)?;

    if owner_id != user.user_id && !user.is_admin {
        return Err(AppError::forbidden(
            "Only the project owner or an administrator can delete this project",
        ));
    }

    // Collect task IDs so we can delete persisted SBOM files from disk after commit
    let mut task_rows = conn
        .query("SELECT public_id FROM tasks WHERE project = ?1;", [id.clone()])
        .await?;
    let mut task_ids = Vec::new();
    while let Some(row) = task_rows.next().await? {
        if let Ok(task_id) = row.get::<String>(0) {
            task_ids.push(task_id);
        }
    }

    let tx = conn.transaction().await?;
    // Clear prod_task reference first so deleting tasks does not violate FOREIGN KEY (prod_task)
    tx.execute(
        "UPDATE projects SET prod_task = NULL WHERE public_id = ?1;",
        [id.clone()],
    )
    .await?;
    tx.execute("DELETE FROM tasks WHERE project = ?1;", [id.clone()])
        .await?;
    tx.execute("DELETE FROM projects WHERE public_id = ?1;", [id])
        .await?;
    tx.commit().await?;

    // Best-effort cleanup of archived or temporary SBOM files on disk
    for task_id in task_ids {
        for suffix in ["-prod-sbom.json", "-sbom.json"] {
            let path = state.save_location.join(format!("{}{}", task_id, suffix));
            if let Err(e) = tokio::fs::remove_file(&path).await {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!("Failed to clean up SBOM file {:?}: {}", path, e);
                }
            }
        }
    }

    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_project_members(
    AuthUser(user): AuthUser,
    Path(project_id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, AppError> {
    let conn = connect_db(&state.db).await?;

    // Verify caller has access to this project
    let mut access_rows = conn
        .query(
            "SELECT p.id, p.owner_id
             FROM projects p
             JOIN user_projects up ON p.id = up.project_id
             WHERE up.user_id = ?1 AND p.public_id = ?2;",
            libsql::params![user.user_id, project_id],
        )
        .await?;
    let access_row = access_rows
        .next()
        .await?
        .ok_or_else(|| AppError::not_found("Project not found"))?;
    let internal_project_id: i64 = access_row.get(0)?;
    let owner_id: i64 = access_row.get(1)?;

    let mut rows = conn
        .query(
            "SELECT u.id, u.email, u.name
             FROM users u
             JOIN user_projects up ON u.id = up.user_id
             WHERE up.project_id = ?1
             ORDER BY u.email ASC;",
            [internal_project_id],
        )
        .await?;

    let mut members = Vec::new();
    while let Some(row) = rows.next().await? {
        let member_id: i64 = row.get(0)?;
        members.push(ProjectMember {
            email: row.get(1).unwrap_or_default(),
            name: row.get(2).unwrap_or_default(),
            is_owner: member_id == owner_id,
        });
    }

    Ok((StatusCode::OK, Json(members)))
}

pub async fn add_project_member(
    AuthUser(user): AuthUser,
    Path(project_id): Path<String>,
    State(state): State<Arc<AppState>>,
    Json(payload): Json<AddMemberRequest>,
) -> Result<impl IntoResponse, AppError> {
    let target_email = payload.email.trim().to_lowercase();
    if target_email.is_empty() {
        return Err(AppError::bad_request("Email is required"));
    }

    let conn = connect_db(&state.db).await?;

    let mut project_rows = conn
        .query(
            "SELECT id, owner_id FROM projects WHERE public_id = ?1;",
            [project_id],
        )
        .await?;
    let project_row = project_rows
        .next()
        .await?
        .ok_or_else(|| AppError::not_found("Project not found"))?;
    let internal_project_id: i64 = project_row.get(0)?;
    let owner_id: i64 = project_row.get(1)?;

    if owner_id != user.user_id && !user.is_admin {
        return Err(AppError::forbidden(
            "Only the project owner or an administrator can manage project members",
        ));
    }

    let mut user_rows = conn
        .query(
            "SELECT id FROM users WHERE LOWER(email) = ?1;",
            [target_email],
        )
        .await?;
    let target_row = user_rows
        .next()
        .await?
        .ok_or_else(|| AppError::not_found("User not found"))?;
    let target_user_id: i64 = target_row.get(0)?;

    let inserted = conn
        .execute(
            "INSERT OR IGNORE INTO user_projects (user_id, project_id) VALUES (?1, ?2);",
            libsql::params![target_user_id, internal_project_id],
        )
        .await?;

    if inserted == 0 {
        return Err(AppError::conflict("User is already a member of this project"));
    }

    Ok((StatusCode::CREATED, "Member added to project"))
}

pub async fn remove_project_member(
    AuthUser(user): AuthUser,
    Path((project_id, member_email)): Path<(String, String)>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, AppError> {
    let target_email = member_email.trim().to_lowercase();
    let conn = connect_db(&state.db).await?;

    let mut project_rows = conn
        .query(
            "SELECT id, owner_id FROM projects WHERE public_id = ?1;",
            [project_id],
        )
        .await?;
    let project_row = project_rows
        .next()
        .await?
        .ok_or_else(|| AppError::not_found("Project not found"))?;
    let internal_project_id: i64 = project_row.get(0)?;
    let owner_id: i64 = project_row.get(1)?;

    if owner_id != user.user_id && !user.is_admin {
        return Err(AppError::forbidden(
            "Only the project owner or an administrator can manage project members",
        ));
    }

    let mut user_rows = conn
        .query(
            "SELECT id FROM users WHERE LOWER(email) = ?1;",
            [target_email],
        )
        .await?;
    let target_row = user_rows
        .next()
        .await?
        .ok_or_else(|| AppError::not_found("User not found"))?;
    let target_user_id: i64 = target_row.get(0)?;

    if target_user_id == owner_id {
        return Err(AppError::bad_request(
            "Cannot remove the project owner from the project",
        ));
    }

    let deleted = conn
        .execute(
            "DELETE FROM user_projects WHERE user_id = ?1 AND project_id = ?2;",
            libsql::params![target_user_id, internal_project_id],
        )
        .await?;

    if deleted == 0 {
        return Err(AppError::not_found("User is not a member of this project"));
    }

    Ok(StatusCode::NO_CONTENT)
}
