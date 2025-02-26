use axum::{
    extract::{Multipart, Path, State},
    http::StatusCode,
    routing::{get, post},
    Router,
};
use libsql::{Builder, Database};
use std::{fs::File, io::Write, sync::Arc};
use tokio::task;

#[derive(Clone)]
struct AppState {
    sender: flume::Sender<SbomTask>,
    db: Arc<Database>,
}

struct SbomTask {
    filename: String,
    data: Vec<u8>,
}

#[tokio::main]
async fn main() {
    let (tx, rx) = flume::unbounded::<SbomTask>();

    let db = Builder::new_local("local.db")
        .build()
        .await
        .unwrap();

    let state = Arc::new(AppState {
        sender: tx.clone(),
        db: Arc::new(db),
    });

    tokio::spawn(worker(rx));

    let app = Router::new()
        .route("/upload", post(upload_sbom))
        .route("/tasks/{id}", get(task))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000")
        .await
        .unwrap();

    axum::serve(listener, app).await.unwrap();
}

async fn task(
    Path(_id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _conn = state.db.connect().unwrap();

    Ok(StatusCode::OK)
}

async fn upload_sbom(
    State(state): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> Result<StatusCode, (StatusCode, String)> {
    while let Some(field) = multipart.next_field().await.unwrap() {
        if field.name().unwrap() != "sbom" {
            continue;
        }

        let filename = field.file_name().map(|s| s.to_string());
        if let Some(filename) = filename {
            let file = field.bytes().await.unwrap().clone();
            let data = file.to_vec();
            state
                .sender
                .send_async(SbomTask { filename, data })
                .await
                .map_err(|_| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Failed to queue file".to_string(),
                    )
                })?;
            return Ok(StatusCode::ACCEPTED);
        }
    }
    Err((StatusCode::BAD_REQUEST, "No file uploaded".to_string()))
}

async fn worker(receiver: flume::Receiver<SbomTask>) {
    while let Ok(task) = receiver.recv_async().await {
        println!("📥 Received file: {}", task.filename);
        println!("🔄 Processing file: {}", task.filename);
        let _id = format!("{}-sbom.json", task.filename);
        task::spawn_blocking(move || {
            let mut file = File::create("test.json").expect("Failed to create file");
            file.write_all(&task.data).expect("Failed to write data");

            let output = std::process::Command::new("grype")
                .args(["sbom:test.json", "-o", "json"])
                .output()
                .expect("Failed to execute command");

            println!("Status: {}", output.status);
            println!("Stdout: {}", String::from_utf8_lossy(&output.stdout));
            println!("Stderr: {}", String::from_utf8_lossy(&output.stderr));
        })
        .await
        .expect("Worker task failed");
    }
}
