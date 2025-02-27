use axum::{
    extract::{Multipart, Path, State},
    http::StatusCode,
    routing::{get, post},
    Router,
};
use clap::Args;
use libsql::Database;
use std::fs;
use std::{fs::File, io::Write, sync::Arc};
use tokio::task;

#[derive(Args, Debug)]
/// Starts the server
pub struct RunCmd {
    /// the port of the program
    #[arg(short, long)]
    port: Option<u32>,
    /// listen globally
    #[arg(short, long, default_value_t = false)]
    global: bool,
}

#[derive(Clone)]
struct AppState {
    sender: flume::Sender<SbomTask>,
    db: Arc<Database>,
}

struct SbomTask {
    filename: String,
    data: Vec<u8>,
}

impl RunCmd {
    pub async fn run(self, db: Database) {
        let (tx, rx) = flume::unbounded::<SbomTask>();

        let state = Arc::new(AppState {
            sender: tx.clone(),
            db: Arc::new(db),
        });

        tokio::spawn(worker(rx));

        let app = Router::new()
            .route("/upload", post(upload_sbom))
            .route("/tasks/{id}", get(task))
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
        let file_name = format!("/sboms/{}-sbom.json", task.filename);
        task::spawn_blocking(move || {
            let mut file = File::create(&file_name).expect("Failed to create file");
            file.write_all(&task.data).expect("Failed to write data");

            let output = std::process::Command::new("grype")
                .args(["sbom:test.json", "-o", "json"])
                .output()
                .expect("Failed to execute command");

            println!("Status: {}", output.status);

            //TODO: upload res to db
            //Upload sbom to storage if it is supported.
            //println!("Stdout: {}", String::from_utf8_lossy(&output.stdout));
            //println!("Stderr: {}", String::from_utf8_lossy(&output.stderr));

            let delete_task = fs::remove_file(file_name);
            if delete_task.is_err() {
                let error = delete_task.err().unwrap();
                println!("Error deleting file: {}", error);
            }
        })
        .await
        .expect("Worker task failed");
    }
}
