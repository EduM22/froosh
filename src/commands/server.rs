use axum::{
    extract::{FromRequestParts, Multipart, Path, Query, State},
    http::{request::Parts, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse},
    routing::{delete, get, post},
    Json, Router,
};
use clap::Args;
use libsql::Database;
use nanoid::nanoid;
use serde::{Deserialize, Deserializer, Serialize};
use std::{fs::File, io::Write, sync::Arc};

use super::utils::{generate_token, hash_password, verify_password, verify_token};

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
    jwt_secret: Vec<u8>,
}

struct AuthUser(pub i64);

impl FromRequestParts<Arc<AppState>> for AuthUser {
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let auth_header = parts
            .headers
            .get("authorization")
            .and_then(|h| h.to_str().ok());

        if let Some(auth_header) = auth_header {
            if let Some(token) = auth_header.strip_prefix("Bearer ") {
                if let Ok(user_id) = verify_token(token, &state.jwt_secret) {
                    return Ok(AuthUser(user_id));
                }
            }
        }

        Err((StatusCode::UNAUTHORIZED, "Missing or invalid authorization token"))
    }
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

#[derive(Deserialize)]
struct RegisterRequest {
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

#[derive(Serialize)]
struct TaskItem {
    id: String,
    project: String,
    is_prod: bool,
    vuln_count: usize,
    status: String,
    created_at: String,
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

        let jwt_secret = std::env::var("JWT_SECRET")
            .unwrap_or_else(|_| "froosh-default-secret-key-change-me".to_string())
            .into_bytes();

        let server_db = Arc::clone(&db);
        let worker_db = Arc::clone(&db);

        let state = Arc::new(AppState {
            sender: tx.clone(),
            db: server_db,
            jwt_secret,
        });

        let sboms_location = self.save_location.unwrap_or_else(|| "./sboms".to_string());

        if let Err(e) = ensure_path_exists(&sboms_location).await {
            eprintln!("Failed to create SBOM directory '{}': {}", sboms_location, e);
        }

        tokio::spawn(worker(rx, worker_db, sboms_location));

        let app = Router::new()
            .route("/", get(serve_dashboard))
            .route("/dash", get(serve_dashboard))
            .route("/login", post(login))
            .route("/users", post(create_user))
            .route("/projects", get(projects))
            .route("/projects", post(create_project))
            .route("/projects/{id}", get(project))
            .route("/projects/{id}", delete(remove_project))
            .route("/projects/{id}/tasks", get(project_tasks))
            .route("/upload", post(upload_sbom))
            .route("/tasks/{id}", get(task))
            .with_state(state);

        let mut ip = "127.0.0.1";
        let mut port = 3000;
        if self.global {
            ip = "0.0.0.0";
        }
        if let Some(p) = self.port {
            port = p;
        }

        let address = format!("{}:{}", ip, port);
        let listener = match tokio::net::TcpListener::bind(&address).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("Failed to bind server address {}: {}", address, e);
                return;
            }
        };

        println!("Froosh server listening on http://{}", address);

        if let Err(e) = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await
        {
            eprintln!("Server error: {}", e);
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut stream) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            stream.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    println!("Shutdown signal received, shutting down gracefully...");
}

async fn serve_dashboard() -> impl IntoResponse {
    Html(include_str!("../../static/index.html"))
}

async fn login(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<LoginRequest>,
) -> impl IntoResponse {
    let conn = match connect_db(&state.db).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Database connection failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database connection failed").into_response();
        }
    };
    let mut stmt = match conn
        .prepare("SELECT id, password FROM users WHERE email = ?")
        .await
    {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Prepare statement failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Prepare statement failed").into_response();
        }
    };

    let mut rows = match stmt.query([payload.email]).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Query failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Query failed").into_response();
        }
    };

    let row = match rows.next().await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (StatusCode::UNAUTHORIZED, "Invalid credentials").into_response();
        }
        Err(e) => {
            eprintln!("Rows next failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database query error").into_response();
        }
    };

    let user_id: i64 = match row.get(0) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("Row get user id failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database row error").into_response();
        }
    };

    let stored_hash: String = match row.get(1) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Row get password failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database row error").into_response();
        }
    };

    match verify_password(payload.password.as_bytes(), stored_hash) {
        Ok(_) => match generate_token(user_id, &state.jwt_secret) {
            Ok(token) => (StatusCode::OK, Json(LoginResponse { token })).into_response(),
            Err(e) => {
                eprintln!("Token generation error: {}", e);
                (StatusCode::INTERNAL_SERVER_ERROR, "Token generation failed").into_response()
            }
        },
        Err(e) => {
            eprintln!("Verification failed: {}", e);
            (StatusCode::UNAUTHORIZED, "Invalid credentials").into_response()
        }
    }
}

async fn create_user(
    AuthUser(_inviter_id): AuthUser,
    State(state): State<Arc<AppState>>,
    Json(payload): Json<RegisterRequest>,
) -> impl IntoResponse {
    let conn = match connect_db(&state.db).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Database connection failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database connection failed").into_response();
        }
    };

    let mut check_stmt = match conn
        .prepare("SELECT COUNT(*) FROM users WHERE email = ?")
        .await
    {
        Ok(s) => s,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to prepare query").into_response(),
    };

    let mut rows = match check_stmt.query([payload.email.clone()]).await {
        Ok(r) => r,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to execute query").into_response(),
    };

    if let Ok(Some(row)) = rows.next().await {
        let count: i64 = row.get(0).unwrap_or(0);
        if count > 0 {
            return (StatusCode::CONFLICT, "User with this email already exists").into_response();
        }
    }

    let password_hash = match hash_password(payload.password.as_bytes()) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Password hashing failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Password processing error").into_response();
        }
    };

    let mut insert_stmt = match conn
        .prepare("INSERT INTO users (name, email, password) VALUES (?1, ?2, ?3)")
        .await
    {
        Ok(s) => s,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to prepare insert statement").into_response(),
    };

    if let Err(e) = insert_stmt
        .execute(libsql::params![payload.email.clone(), payload.email, password_hash])
        .await
    {
        eprintln!("Failed to insert user: {}", e);
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to create user").into_response();
    }

    (StatusCode::CREATED, "User created successfully").into_response()
}

async fn create_project(
    AuthUser(user_id): AuthUser,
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

    let public_id = nanoid!();
    let name = payload.name;
    let description = payload.description;

    if tx
        .execute(
            "INSERT INTO projects (public_id, name, description, owner_id) VALUES (?1, ?2, ?3, ?4);",
            libsql::params![public_id.clone(), name, description, user_id],
        )
        .await
        .is_err()
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to insert project").into_response();
    }

    if tx
        .execute(
            "INSERT INTO user_projects (user_id, project_id) VALUES (?1, (SELECT id FROM projects WHERE public_id = ?2));",
            libsql::params![user_id, public_id.clone()],
        )
        .await
        .is_err()
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to insert user project link").into_response();
    }

    if tx.commit().await.is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to commit transaction").into_response();
    }

    let mut headers = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(&public_id) {
        headers.insert("Location", hv);
    }

    (StatusCode::CREATED, headers).into_response()
}

async fn projects(
    AuthUser(user_id): AuthUser,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let conn = match connect_db(&state.db).await {
        Ok(c) => c,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Database connection failed").into_response(),
    };

    let mut stmt = match conn
        .prepare(
            "SELECT p.public_id, p.name, p.description 
                 FROM projects p
                 JOIN user_projects up ON p.id = up.project_id
                 WHERE up.user_id = ?1",
        )
        .await
    {
        Ok(s) => s,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to prepare statement").into_response(),
    };

    let mut rows = match stmt.query([user_id]).await {
        Ok(r) => r,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to query projects").into_response(),
    };

    let mut local_projects = Vec::new();

    loop {
        match rows.next().await {
            Ok(Some(row)) => {
                let id: String = row.get(0).unwrap_or_default();
                let name: String = row.get(1).unwrap_or_default();
                let description: String = row.get(2).unwrap_or_default();
                local_projects.push(Project { id, name, description });
            }
            Ok(None) => break,
            Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Failed reading projects data").into_response(),
        }
    }

    (StatusCode::OK, Json(local_projects)).into_response()
}

async fn project(
    AuthUser(user_id): AuthUser,
    Path(id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let conn = match connect_db(&state.db).await {
        Ok(c) => c,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Database connection failed").into_response(),
    };

    let mut stmt = match conn
        .prepare(
            "SELECT p.public_id, p.name, p.description
                 FROM projects p
                 JOIN user_projects up ON p.id = up.project_id
                 WHERE up.user_id = ?1 AND p.public_id = ?2",
        )
        .await
    {
        Ok(s) => s,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to prepare statement").into_response(),
    };

    let mut rows = match stmt.query(libsql::params![user_id, id]).await {
        Ok(r) => r,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Database query error").into_response(),
    };

    match rows.next().await {
        Ok(Some(row)) => {
            let local_project = Project {
                id: row.get(0).unwrap_or_default(),
                name: row.get(1).unwrap_or_default(),
                description: row.get(2).unwrap_or_default(),
            };
            (StatusCode::OK, Json(local_project)).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, "Project not found").into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Error reading project data").into_response(),
    }
}

async fn remove_project(
    AuthUser(user_id): AuthUser,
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

    if tx
        .execute(
            "DELETE FROM tasks WHERE project = ?1 AND (SELECT owner_id FROM projects WHERE public_id = ?1) = ?2;",
            libsql::params![id.clone(), user_id],
        )
        .await
        .is_err()
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to delete tasks").into_response();
    }

    if tx
        .execute(
            "DELETE FROM projects WHERE public_id = ?1 AND owner_id = ?2;",
            libsql::params![id, user_id],
        )
        .await
        .is_err()
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to delete project").into_response();
    }

    if tx.commit().await.is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to commit transaction").into_response();
    }

    (StatusCode::NO_CONTENT, "").into_response()
}

async fn task(
    AuthUser(user_id): AuthUser,
    Path(id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let conn = match connect_db(&state.db).await {
        Ok(c) => c,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Database connection failed").into_response(),
    };

    let mut stmt = match conn
        .prepare(
            "SELECT t.public_id, t.data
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

    let mut rows = match stmt.query(libsql::params![user_id, id]).await {
        Ok(r) => r,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Database query error").into_response(),
    };

    match rows.next().await {
        Ok(Some(row)) => {
            let local_task = Task {
                id: row.get(0).unwrap_or_default(),
                data: row.get(1).unwrap_or_default(),
            };
            (StatusCode::OK, Json(local_task)).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, "Task not found").into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Error reading task data").into_response(),
    }
}

async fn project_tasks(
    AuthUser(user_id): AuthUser,
    Path(id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let conn = match connect_db(&state.db).await {
        Ok(c) => c,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Database connection failed").into_response(),
    };

    let mut stmt = match conn
        .prepare(
            "SELECT t.public_id, t.data, p.prod_task, COALESCE(t.created_at, 'N/A')
                 FROM tasks t
                 JOIN projects p ON t.project = p.public_id
                 JOIN user_projects up ON p.id = up.project_id
                 WHERE up.user_id = ?1 AND p.public_id = ?2
                 ORDER BY t.id DESC",
        )
        .await
    {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to prepare project_tasks statement: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to prepare statement").into_response();
        }
    };

    let mut rows = match stmt.query(libsql::params![user_id, id.clone()]).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Database query error in project_tasks: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database query error").into_response();
        }
    };

    let mut task_items = Vec::new();

    loop {
        match rows.next().await {
            Ok(Some(row)) => {
                let public_id: String = row.get(0).unwrap_or_default();
                let data: String = row.get(1).unwrap_or_default();
                let prod_task: Option<String> = row.get(2).ok();
                let created_at: String = row.get(3).unwrap_or_else(|_| "Just now".to_string());

                let is_prod = prod_task.as_deref() == Some(&public_id);
                
                let vuln_count = if let Ok(json) = serde_json::from_str::<serde_json::Value>(&data) {
                    if let Some(m) = json.get("matches").and_then(|m| m.as_array()) {
                        m.len()
                    } else if let Some(v) = json.get("vulnerabilities").and_then(|v| v.as_array()) {
                        v.len()
                    } else {
                        0
                    }
                } else {
                    0
                };

                task_items.push(TaskItem {
                    id: public_id,
                    project: id.clone(),
                    is_prod,
                    vuln_count,
                    status: "COMPLETED".to_string(),
                    created_at,
                });
            }
            Ok(None) => break,
            Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Error reading task rows").into_response(),
        }
    }

    (StatusCode::OK, Json(task_items)).into_response()
}

async fn upload_sbom(
    AuthUser(_user_id): AuthUser,
    Query(params): Query<UploadParams>,
    State(state): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    while let Ok(Some(field)) = multipart.next_field().await {
        if field.name() != Some("sbom") {
            continue;
        }

        let filename = field.file_name().map(|s| s.to_string());
        if let Some(_filename) = filename {
            let data = match field.bytes().await {
                Ok(bytes) => bytes.to_vec(),
                Err(_) => {
                    return (StatusCode::BAD_REQUEST, "Failed to read upload payload").into_response();
                }
            };

            let id = nanoid!();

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
            if let Ok(hv) = HeaderValue::from_str(&id) {
                headers.insert("X-Froosh-Task-Id", hv);
            }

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

        let processing_result = tokio::task::spawn_blocking(move || {
            let mut file = match File::create(&filename) {
                Ok(f) => f,
                Err(e) => return Err(format!("Failed to create file {}: {}", filename, e)),
            };

            if let Err(e) = file.write_all(&task.data) {
                return Err(format!("Failed to write data to {}: {}", filename, e));
            }

            let sbom_arg = format!("sbom:{}", &filename);
            match std::process::Command::new("grype")
                .args([sbom_arg.as_str(), "-o", "json"])
                .output()
            {
                Ok(output) => Ok((output.status, output.stdout, output.stderr)),
                Err(e) => Err(format!("Failed to execute grype command: {}", e)),
            }
        })
        .await;

        let (status, stdout, stderr) = match processing_result {
            Ok(Ok(res)) => res,
            Ok(Err(err_msg)) => {
                eprintln!("Worker IO/Command error: {}", err_msg);
                continue;
            }
            Err(join_err) => {
                eprintln!("Blocking worker task panicked: {}", join_err);
                continue;
            }
        };

        if status.success() {
            let conn = match connect_db(&db).await {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Failed to connect to DB in worker: {}", e);
                    continue;
                }
            };

            let mut stmt = match conn
                .prepare("INSERT INTO tasks (public_id, data, project, created_at) VALUES (?1, ?2, ?3, datetime('now'))")
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed to prepare insert statement in worker: {}", e);
                    continue;
                }
            };

            let grype_output = String::from_utf8_lossy(&stdout).to_string();
            if let Err(e) = stmt
                .execute(libsql::params![task.filename.clone(), grype_output, task.project.clone()])
                .await
            {
                eprintln!("Failed to insert data in worker: {}", e);
            } else if task.production {
                if let Ok(mut update_stmt) = conn
                    .prepare("UPDATE projects SET prod_task = ?1 WHERE public_id = ?2")
                    .await
                {
                    if let Err(e) = update_stmt
                        .execute(libsql::params![task.filename.clone(), task.project.clone()])
                        .await
                    {
                        eprintln!("Failed to update prod_task in worker: {}", e);
                    }
                }
            }
        } else {
            let grype_error = String::from_utf8_lossy(&stderr).to_string();
            eprintln!("error from grype: {}", grype_error);
        }

        if task.production {
            println!("Renaming file");
            let prod_filename = format!(
                "{}/{}-prod-sbom.json",
                prod_save_location, task.filename
            );
            if let Err(error) = tokio::fs::rename(&filename_for_move, prod_filename).await {
                eprintln!("Error renaming file: {}", error);
            }
        } else {
            println!("Deleting file");
            if let Err(error) = tokio::fs::remove_file(&filename_for_move).await {
                eprintln!("Error deleting file: {}", error);
            }
        }
    }
}

async fn ensure_path_exists(path: &str) -> std::io::Result<()> {
    tokio::fs::create_dir_all(path).await
}
