use libsql::Database;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone, Serialize, Debug)]
pub struct TaskUpdateEvent {
    pub project_id: String,
    pub task_id: String,
    pub status: String,
}

#[derive(Debug)]
pub struct SbomTask {
    pub production: bool,
    pub task_id: String,
    pub project: String,
    pub file_path: PathBuf,
}

#[derive(Clone)]
pub struct AppState {
    pub sender: flume::Sender<SbomTask>,
    pub db: Arc<Database>,
    pub jwt_secret: Vec<u8>,
    pub tx_events: tokio::sync::broadcast::Sender<TaskUpdateEvent>,
    pub save_location: PathBuf,
}
