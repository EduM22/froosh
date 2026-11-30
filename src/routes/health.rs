use crate::db::connect_db;
use crate::state::AppState;
use crate::worker::check_grype_available;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::Serialize;
use std::sync::Arc;

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    database: &'static str,
    grype: bool,
}

pub async fn health_check(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let db_ok = match connect_db(&state.db).await {
        Ok(conn) => conn.query("SELECT 1;", ()).await.is_ok(),
        Err(_) => false,
    };

    let grype_ok = check_grype_available().await;
    let status = if db_ok && grype_ok {
        "ok"
    } else if db_ok {
        "degraded"
    } else {
        "error"
    };

    let code = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (
        code,
        Json(HealthResponse {
            status,
            database: if db_ok { "ok" } else { "error" },
            grype: grype_ok,
        }),
    )
}
