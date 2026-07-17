use axum::{
    extract::{Multipart, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::{delete, get, post},
    Json, Router,
};
use clap::Args;
use libsql::Database;
use nanoid::nanoid;
use serde::{Deserialize, Deserializer, Serialize};
use std::path::Path as StdPath;
use std::{fs::File, io::Write, sync::Arc};
use tokio::fs::create_dir_all;

use super::utils::verify_password;

#[derive(Args, Debug)]
/// Starts the server
pub struct RunCmd {
    /// the port of the program
    #[arg(short, long)]
    port: Option<u32>,
    /// listen globally
    #[arg(short, long, default_value_t = false)]
    global: bool,
    /// sbom save location
    #[arg(short, long)]
    save_location: Option<String>,
}

#[derive(Clone)]
struct AppState {
    sender: flume::Sender<SbomTask>,
    db: Arc<Database>,
}

struct SbomTask {
    production: bool,
    filename: String,
    project: String,
    data: Vec<u8>,
}

#[derive(Deserialize)]
struct LoginRequest {
    email: String,
    password: String,
}

#[derive(Serialize)]
struct LoginResponse {
    token: String,
}

#[derive(Serialize)]
struct Project {
    id: String,
    name: String,
    description: String,
}

#[derive(Deserialize)]
struct CreateProject {
    name: String,
    description: String,
}

#[derive(Serialize)]
struct Task {
    id: String,
    data: String,
}

fn deserialize_prod<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt.as_deref() {
        Some("true") => Ok(Some(true)),
        Some("false") => Ok(Some(false)),
        Some("") => Ok(Some(true)),
        None => Ok(Some(false)),
        _ => Ok(Some(false)),
    }
}

#[derive(Deserialize)]
struct UploadParams {
    project: String,
    #[serde(default, deserialize_with = "deserialize_prod")]
    prod: Option<bool>,
}

async fn connect_db(db: &Database) -> Result<libsql::Connection, libsql::Error> {
    let conn = db.connect()?;
    conn.execute("PRAGMA foreign_keys = ON;", ()).await?;
    Ok(conn)
}

impl RunCmd {
    pub async fn run(self, db: Database) {
        let (tx, rx) = flume::unbounded::<SbomTask>();

        let db = Arc::new(db);

        let server_db = Arc::clone(&db);
        let worker_db = Arc::clone(&db);

        let state = Arc::new(AppState {
            sender: tx.clone(),
            db: server_db,
        });

        let sboms_location = self.save_location.unwrap_or_else(|| "/sboms".to_string());

        let _ = ensure_path_exists(&sboms_location).await;

        tokio::spawn(worker(rx, worker_db, sboms_location));

        let app = Router::new()
            .route("/login", post(login))
            .route("/projects", get(projects))
            .route("/projects", post(create_project))
            .route("/projects/:id", get(project))
            .route("/projects/:id", delete(remove_project))
            .route("/upload", post(upload_sbom))
            .route("/tasks/:id", get(task))
            .with_state(state);

        let mut ip = "127.0.0.1";
        let mut port = 3000;
        if self.global {
            ip = "0.0.0.0";
        }
        if self.port.is_some() {
            port = self.port.unwrap();
        }

        let address = format!("{}:{}", ip, port);
        let listener = tokio::net::TcpListener::bind(address).await.unwrap();

        axum::serve(listener, app).await.unwrap();
    }
}

async fn login(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<LoginRequest>,
) -> impl IntoResponse {
    let conn = match connect_db(&state.db).await {
        Ok(c) => c,
        Err(e) => {
            println!("Database connection failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database connection failed").into_response();
        }
    };
    let mut stmt = match conn
        .prepare("SELECT password FROM users WHERE email = ?")
        .await
    {
        Ok(s) => s,
        Err(e) => {
            println!("Prepare statement failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Prepare statement failed").into_response();
        }
    };

    let mut rows = match stmt.query([payload.email]).await {
        Ok(r) => r,
        Err(e) => {
            println!("Query failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Query failed").into_response();
        }
    };

    let row = match rows.next().await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (StatusCode::UNAUTHORIZED, "Invalid credentials").into_response();
        }
        Err(e) => {
            println!("Rows next failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database query error").into_response();
        }
    };

    let stored_hash = match row.get::<String>(0) {
        Ok(h) => h,
        Err(e) => {
            println!("Row get failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database row error").into_response();
        }
    };

    match verify_password(payload.password.as_bytes(), stored_hash) {
        Ok(_) => {
            // TODO: generate token
            let token = "".to_string();

            return (StatusCode::OK, Json(LoginResponse { token })).into_response();
        }
        Err(e) => {
            println!("Verification failed: {}", e);
            return (StatusCode::UNAUTHORIZED, "Invalid credentials").into_response();
        }
    }
}

async fn create_project(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<CreateProject>,
) -> impl IntoResponse {
    let conn = match connect_db(&state.db).await {
        Ok(c) => c,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Database connection failed").into_response(),
    };

    let tx = match conn.transaction().await {
        Ok(t) => t,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to start transaction").into_response(),
    };

    let public_id = nanoid();
    let public_id_c = public_id.clone();
    let returned_id = public_id_c.clone();
    let name = payload.name;
    let description = payload.description;
    let uid = "1".to_string();
    let uid_c = uid.clone();

    let project_task = tx
        .execute(
            "INSERT INTO projects (public_id, name, description, owner_id) VALUES (?1, ?2, ?3, ?4);",
            [public_id, name, description, uid],
        )
        .await;

    if project_task.is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to insert project").into_response();
    }

    let user_project_task = tx
        .execute(
            "INSERT INTO user_projects (user_id, project_id) VALUES (?1, (SELECT id FROM projects WHERE public_id = ?2));",
            [uid_c, public_id_c],
        )
        .await;

    if user_project_task.is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to insert user project link").into_response();
    }

    let tx_task = tx.commit().await;

    if tx_task.is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to commit transaction").into_response();
    }

    let mut headers = HeaderMap::new();
    headers.insert("Location", HeaderValue::from_str(&returned_id).unwrap());

    return (StatusCode::CREATED, headers).into_response();
}

async fn projects(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let conn = match connect_db(&state.db).await {
        Ok(c) => c,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Database connection failed").into_response(),
    };

    let mut stmt = match conn
        .prepare(
            "SELECT p.id, p.public_id, p.name, p.description 
                 FROM projects p
                 JOIN user_projects up ON p.id = up.project_id
                 WHERE up.user_id = ?1",
        )
        .await
    {
        Ok(s) => s,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to prepare statement").into_response(),
    };

    let data = stmt.query([1]).await;
    if data.is_ok() {
        let mut rows = data.unwrap();

        let mut local_projects = Vec::new();

        while let Some(row) = rows.next().await.unwrap() {
            local_projects.push(Project {
                id: row.get(1).unwrap(),
                name: row.get(2).unwrap(),
                description: row.get(3).unwrap(),
            });
        }

        return (StatusCode::OK, Json(local_projects)).into_response();
    }

    return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to query projects").into_response();
}

async fn project(
    Path(id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let conn = match connect_db(&state.db).await {
        Ok(c) => c,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Database connection failed").into_response(),
    };

    let mut stmt = match conn
        .prepare(
            "SELECT p.id, p.public_id, p.name, p.description
                 FROM projects p
                 JOIN user_projects up ON p.id = up.project_id
                 WHERE up.user_id = ?1 AND p.public_id = ?2",
        )
        .await
    {
        Ok(s) => s,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to prepare statement").into_response(),
    };

    let data = stmt.query_row(["1", &id]).await;

    if data.is_ok() {
        let row = data.unwrap();

        let local_project = Project {
            id: row.get(1).unwrap(),
            name: row.get(2).unwrap(),
            description: row.get(3).unwrap(),
        };

        return (StatusCode::OK, Json(local_project)).into_response();
    }

    return (StatusCode::NOT_FOUND, "Project not found").into_response();
}

async fn remove_project(
    Path(id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let conn = match connect_db(&state.db).await {
        Ok(c) => c,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Database connection failed").into_response(),
    };

    let tx = match conn.transaction().await {
        Ok(t) => t,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to start transaction").into_response(),
    };

    let uid = "1".to_string();
    let local_id = id.clone(); // fix
    let local_uid = uid.clone(); // fix

    if tx
        .execute(
            "DELETE FROM tasks WHERE project = (SELECT public_id FROM projects WHERE id = ?1 AND owner_id = ?2);",
            [id, uid],
        )
        .await
        .is_err()
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to delete tasks").into_response();
    }

    if tx
        .execute(
            "DELETE FROM projects WHERE id = ?1 AND owner_id = ?2;",
            [local_id, local_uid],
        )
        .await
        .is_err()
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to delete project").into_response();
    }

    if tx.commit().await.is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to commit transaction").into_response();
    }

    return (StatusCode::NO_CONTENT, "").into_response();
}

async fn task(
    Path(id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let conn = match connect_db(&state.db).await {
        Ok(c) => c,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Database connection failed").into_response(),
    };

    let mut stmt = match conn
        .prepare(
            "SELECT t.id, t.public_id, t.project, t.data
                 FROM tasks t
                 JOIN projects p ON t.project = p.public_id
                 JOIN user_projects up ON p.id = up.project_id
                 WHERE up.user_id = ?1 AND t.public_id = ?2",
        )
        .await
    {
        Ok(s) => s,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to prepare statement").into_response(),
    };

    let data = stmt.query_row(["1", &id]).await;

    if data.is_ok() {
        let row = data.unwrap();

        let local_task = Task {
            id: row.get(1).unwrap(),
            data: row.get(3).unwrap(),
        };

        return (StatusCode::OK, Json(local_task)).into_response();
    }

    return (StatusCode::NOT_FOUND, "Task not found").into_response();
}

async fn upload_sbom(
    Query(params): Query<UploadParams>,
    State(state): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    while let Some(field) = multipart.next_field().await.unwrap() {
        if field.name().unwrap() != "sbom" {
            continue;
        }

        let filename = field.file_name().map(|s| s.to_string());
        if let Some(_filename) = filename {
            let file = field.bytes().await.unwrap().clone();
            let data = file.to_vec();

            let id = nanoid();

            match state
                .sender
                .send_async(SbomTask {
                    project: params.project.clone(),
                    production: params.prod.unwrap_or(false),
                    filename: id.clone(),
                    data,
                })
                .await
            {
                Ok(_) => {}
                Err(_) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Failed to queue file".to_string(),
                    )
                        .into_response();
                }
            }

            let mut headers = HeaderMap::new();
            headers.insert("X-Froosh-Task-Id", HeaderValue::from_str(&id).unwrap());

            return (StatusCode::ACCEPTED, headers).into_response();
        }
    }

    (StatusCode::BAD_REQUEST, "No file uploaded").into_response()
}

async fn worker(
    receiver: flume::Receiver<SbomTask>,
    db: Arc<Database>,
    save_location: String,
) {
    while let Ok(task) = receiver.recv_async().await {
        println!("📥 Received file: {}", task.filename);
        println!("🔄 Processing file: {}", task.filename);
        let prod_save_location = save_location.clone();
        let filename = format!("{}/{}-sbom.json", save_location, task.filename);
        let filename_for_move = filename.clone();

        let processing_result = task::spawn_blocking(move || {
            let mut file = File::create(&filename).expect("Failed to create file");
            file.write_all(&task.data).expect("Failed to write data");

            let sbom_arg = format!("sbom:{}", &filename);
            let output = std::process::Command::new("grype")
                .args([sbom_arg.as_str(), "-o", "cyclonedx-json"])
                .output()
                .expect("Failed to execute command");

            (output.status, output.stdout, output.stderr)
        })
        .await
        .expect("Worker task failed");

        let (status, stdout, stderr) = processing_result;

        if status.success() {
            let conn = match connect_db(&db).await {
                Ok(c) => c,
                Err(e) => {
                    println!("Failed to connect to DB in worker: {}", e);
                    continue;
                }
            };

            let mut stmt = match conn
                .prepare("INSERT INTO tasks (public_id, data, project) VALUES (?1, ?2, ?3)")
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    println!("Failed to prepare insert statement in worker: {}", e);
                    continue;
                }
            };

            let grype_output = String::from_utf8_lossy(&stdout).to_string();
            if let Err(e) = stmt
                .execute([task.filename.clone(), grype_output, task.project.clone()])
                .await
            {
                println!("Failed to insert data in worker: {}", e);
            }
        } else {
            let grype_error = String::from_utf8_lossy(&stderr).to_string();

            println!("error from grype: {}", grype_error);
        }

        if task.production {
            println!("Renaming file");
            let prod_filename = format!(
                "{}/{}-prod-sbom.json",
                prod_save_location, task.filename
            );
            if let Err(error) = tokio::fs::rename(&filename_for_move, prod_filename).await {
                println!("Error renaming file: {}", error);
            }
        } else {
            println!("Deleting file");
            if let Err(error) = tokio::fs::remove_file(&filename_for_move).await {
                println!("Error deleting file: {}", error);
            }
        }
    }
}

async fn ensure_path_exists(path: &str) -> std::io::Result<()> {
    tokio::fs::create_dir_all(path).await
}
