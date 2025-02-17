use std::sync::Arc;

use axum::{
    extract::{Multipart, State},
    http::StatusCode,
    routing::post,
    Router,
};
use tokio::task;

#[derive(Clone)]
struct AppState {
    sender: flume::Sender<SbomTask>,
}

struct SbomTask {
    filename: String,
    data: Vec<u8>,
}

#[tokio::main]
async fn main() {
    let (tx, rx) = flume::unbounded::<SbomTask>();

    let state = Arc::new(AppState { sender: tx.clone() });

    tokio::spawn(worker(rx));

    let app = Router::new()
        .route("/upload", post(upload_sbom))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000")
        .await
        .unwrap();

    axum::serve(listener, app).await.unwrap();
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
        task::spawn_blocking(move || {
            let content = String::from_utf8_lossy(&task.data);
            let sbom_format = if content.contains("bomFormat") {
                "CycloneDX"
            } else if content.contains("spdxVersion") {
                "SPDX"
            } else {
                "Unknown"
            };
            println!("✅ {} is a {} SBOM", task.filename, sbom_format)
        })
        .await
        .expect("Worker task failed");
    }
}
