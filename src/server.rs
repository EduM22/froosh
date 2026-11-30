use crate::auth::generate_random_secret;
use crate::routes::build_router;
use crate::state::{AppState, SbomTask, TaskUpdateEvent};
use crate::worker::worker;
use clap::Args;
use libsql::Database;
use std::path::PathBuf;
use std::sync::Arc;

const TASK_QUEUE_CAPACITY: usize = 128;

#[derive(Args, Debug)]
/// Starts the Froosh server
pub struct RunCmd {
    /// Port to listen on
    #[arg(short, long, default_value_t = 3000)]
    pub port: u16,

    /// Listen on 0.0.0.0 instead of 127.0.0.1
    #[arg(short, long, default_value_t = false)]
    pub global: bool,

    /// Directory where uploaded and production SBOM files are stored
    #[arg(short, long, default_value = "./sboms")]
    pub save_location: String,

    /// Maximum number of concurrent Grype scans
    #[arg(short, long, default_value_t = 4)]
    pub concurrency: usize,
}

impl RunCmd {
    pub async fn run(self, db: Database) {
        let (tx, rx) = flume::bounded::<SbomTask>(TASK_QUEUE_CAPACITY);
        let (tx_events, _rx_events) = tokio::sync::broadcast::channel::<TaskUpdateEvent>(256);

        let db = Arc::new(db);

        let jwt_secret = match std::env::var("JWT_SECRET") {
            Ok(secret) if !secret.trim().is_empty() => secret.into_bytes(),
            _ => {
                tracing::warn!(
                    "JWT_SECRET is not set; generated an ephemeral random secret for this run. \
                     Set JWT_SECRET in production to keep sessions valid across restarts."
                );
                generate_random_secret()
            }
        };

        let save_location = PathBuf::from(&self.save_location);
        if let Err(e) = tokio::fs::create_dir_all(&save_location).await {
            tracing::error!("Failed to create SBOM directory '{:?}': {}", save_location, e);
            std::process::exit(1);
        }

        let worker_handle = tokio::spawn(worker(
            rx,
            Arc::clone(&db),
            save_location.clone(),
            tx_events.clone(),
            self.concurrency.max(1),
        ));

        let state = Arc::new(AppState {
            sender: tx,
            db,
            jwt_secret,
            tx_events,
            save_location,
        });

        let app = build_router(state);

        let ip = if self.global { "0.0.0.0" } else { "127.0.0.1" };
        let address = format!("{}:{}", ip, self.port);

        let listener = match tokio::net::TcpListener::bind(&address).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("Failed to bind server address {}: {}", address, e);
                return;
            }
        };

        tracing::info!("Froosh server listening on http://{}", address);

        if let Err(e) = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await
        {
            tracing::error!("Server error: {}", e);
        }

        // `app` and its `AppState` (holding `flume::Sender`) have been dropped above.
        // Wait for the background worker to finish any in-flight scans before exiting.
        tracing::info!("Waiting for in-flight SBOM scans to complete...");
        if let Err(e) = worker_handle.await {
            tracing::error!("Worker task failed during shutdown: {}", e);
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
        if let Ok(mut stream) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            stream.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("Shutdown signal received, shutting down gracefully...");
}
