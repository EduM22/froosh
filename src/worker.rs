use crate::db::{compute_severity_counts, connect_db};
use crate::state::{SbomTask, TaskUpdateEvent};
use libsql::Database;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub async fn check_grype_available() -> bool {
    tokio::process::Command::new("grype")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|status| status.success())
        .unwrap_or(false)
}

pub async fn worker(
    receiver: flume::Receiver<SbomTask>,
    db: Arc<Database>,
    save_location: PathBuf,
    tx_events: tokio::sync::broadcast::Sender<TaskUpdateEvent>,
    max_concurrency: usize,
) {
    let semaphore = Arc::new(Semaphore::new(max_concurrency.max(1)));
    let mut join_set = JoinSet::new();

    while let Ok(task) = receiver.recv_async().await {
        // Reap any already-finished tasks so JoinSet doesn't grow unboundedly
        while join_set.try_join_next().is_some() {}

        let Ok(permit) = Arc::clone(&semaphore).acquire_owned().await else {
            break;
        };

        let db = Arc::clone(&db);
        let save_location = save_location.clone();
        let tx_events = tx_events.clone();

        join_set.spawn(async move {
            let _permit = permit;
            process_single_task(task, db, save_location, tx_events).await;
        });
    }

    // Drain all in-flight scans cleanly during graceful shutdown
    while let Some(res) = join_set.join_next().await {
        if let Err(e) = res {
            tracing::error!("Worker scan task panicked: {}", e);
        }
    }

    tracing::info!("Background scan worker shut down cleanly");
}

async fn process_single_task(
    task: SbomTask,
    db: Arc<Database>,
    save_location: PathBuf,
    tx_events: tokio::sync::broadcast::Sender<TaskUpdateEvent>,
) {
    tracing::info!(task_id = %task.task_id, project = %task.project, "Processing SBOM task");

    match connect_db(&db).await {
        Ok(conn) => {
            if let Err(e) = conn
                .execute(
                    "UPDATE tasks SET status = 'PROCESSING' WHERE public_id = ?1;",
                    libsql::params![task.task_id.clone()],
                )
                .await
            {
                tracing::error!(task_id = %task.task_id, "Failed to mark task PROCESSING: {}", e);
            }
        }
        Err(e) => {
            tracing::error!(task_id = %task.task_id, "Database connection failed: {}", e);
        }
    }

    let _ = tx_events.send(TaskUpdateEvent {
        project_id: task.project.clone(),
        task_id: task.task_id.clone(),
        status: "PROCESSING".to_string(),
    });

    let sbom_arg = format!("sbom:{}", task.file_path.display());
    let output_result = tokio::process::Command::new("grype")
        .args([sbom_arg.as_str(), "-o", "json"])
        .output()
        .await;

    let conn_res = connect_db(&db).await;

    match output_result {
        Ok(output) if output.status.success() => {
            let grype_output = String::from_utf8_lossy(&output.stdout).to_string();
            let (vuln_count, sev) = compute_severity_counts(&grype_output);

            match conn_res {
                Ok(conn) => {
                    if let Err(e) = conn
                        .execute(
                            "UPDATE tasks
                             SET status = 'COMPLETED',
                                 data = ?1,
                                 error_message = NULL,
                                 vuln_count = ?2,
                                 critical_count = ?3,
                                 high_count = ?4,
                                 medium_count = ?5,
                                 low_count = ?6,
                                 counts_computed = 1
                             WHERE public_id = ?7;",
                            libsql::params![
                                grype_output,
                                vuln_count as i64,
                                sev.critical as i64,
                                sev.high as i64,
                                sev.medium as i64,
                                sev.low as i64,
                                task.task_id.clone()
                            ],
                        )
                        .await
                    {
                        tracing::error!(task_id = %task.task_id, "Failed to save scan results: {}", e);
                    }

                    if task.production {
                        if let Err(e) = conn
                            .execute(
                                "UPDATE projects SET prod_task = ?1 WHERE public_id = ?2;",
                                libsql::params![task.task_id.clone(), task.project.clone()],
                            )
                            .await
                        {
                            tracing::error!(
                                task_id = %task.task_id,
                                project = %task.project,
                                "Failed to update project prod_task: {}",
                                e
                            );
                        }
                    }
                }
                Err(e) => {
                    tracing::error!(task_id = %task.task_id, "Database connection failed: {}", e);
                }
            }

            let _ = tx_events.send(TaskUpdateEvent {
                project_id: task.project.clone(),
                task_id: task.task_id.clone(),
                status: "COMPLETED".to_string(),
            });

            if task.production {
                let prod_path = save_location.join(format!("{}-prod-sbom.json", task.task_id));
                if let Err(e) = tokio::fs::rename(&task.file_path, &prod_path).await {
                    tracing::warn!(
                        task_id = %task.task_id,
                        "Failed to archive production SBOM to {:?}: {}",
                        prod_path,
                        e
                    );
                }
            } else if let Err(e) = tokio::fs::remove_file(&task.file_path).await {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(
                        task_id = %task.task_id,
                        "Failed to remove temporary SBOM file {:?}: {}",
                        task.file_path,
                        e
                    );
                }
            }

            tracing::info!(
                task_id = %task.task_id,
                vulnerabilities = vuln_count,
                "Completed SBOM scan"
            );
        }
        Ok(output) => {
            let grype_error = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let err_msg = if grype_error.is_empty() {
                format!("grype exited with status {}", output.status)
            } else {
                grype_error
            };
            mark_task_failed(&conn_res, &task, &err_msg, &tx_events).await;
        }
        Err(e) => {
            let err_msg = format!("Failed to execute grype command: {}", e);
            mark_task_failed(&conn_res, &task, &err_msg, &tx_events).await;
        }
    }
}

async fn mark_task_failed(
    conn_res: &Result<libsql::Connection, libsql::Error>,
    task: &SbomTask,
    err_msg: &str,
    tx_events: &tokio::sync::broadcast::Sender<TaskUpdateEvent>,
) {
    tracing::error!(task_id = %task.task_id, error = %err_msg, "SBOM scan failed");

    match conn_res {
        Ok(conn) => {
            if let Err(e) = conn
                .execute(
                    "UPDATE tasks SET status = 'FAILED', error_message = ?1 WHERE public_id = ?2;",
                    libsql::params![err_msg.to_string(), task.task_id.clone()],
                )
                .await
            {
                tracing::error!(task_id = %task.task_id, "Failed to update FAILED status: {}", e);
            }
        }
        Err(e) => {
            tracing::error!(task_id = %task.task_id, "Database connection failed: {}", e);
        }
    }

    let _ = tx_events.send(TaskUpdateEvent {
        project_id: task.project.clone(),
        task_id: task.task_id.clone(),
        status: "FAILED".to_string(),
    });

    if let Err(e) = tokio::fs::remove_file(&task.file_path).await {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(
                task_id = %task.task_id,
                "Failed to remove temporary SBOM file {:?}: {}",
                task.file_path,
                e
            );
        }
    }
}
