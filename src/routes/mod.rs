pub mod health;
pub mod projects;
pub mod tasks;
pub mod users;

use crate::state::AppState;
use axum::extract::DefaultBodyLimit;
use axum::response::{Html, IntoResponse};
use axum::routing::{delete, get, post};
use axum::Router;
use std::sync::Arc;

async fn serve_dashboard() -> impl IntoResponse {
    Html(include_str!("../../static/index.html"))
}

pub fn build_router(state: Arc<AppState>) -> Router {
    // Allow up to 50 MiB SBOM payloads (+ 1 MiB multipart framing overhead) strictly on /upload
    let upload_route = Router::new()
        .route("/upload", post(tasks::upload_sbom))
        .layer(DefaultBodyLimit::max(tasks::MAX_UPLOAD_BYTES + 1024 * 1024));

    Router::new()
        .route("/", get(serve_dashboard))
        .route("/dash", get(serve_dashboard))
        .route("/health", get(health::health_check))
        .route("/login", post(users::login))
        .route("/users", post(users::create_user))
        .route("/users/me/password", post(users::change_password))
        .route("/projects", get(projects::list_projects))
        .route("/projects", post(projects::create_project))
        .route("/projects/{id}", get(projects::get_project))
        .route("/projects/{id}", delete(projects::remove_project))
        .route("/projects/{id}/members", get(projects::list_project_members))
        .route("/projects/{id}/members", post(projects::add_project_member))
        .route(
            "/projects/{id}/members/{email}",
            delete(projects::remove_project_member),
        )
        .route("/projects/{id}/tasks", get(tasks::project_tasks))
        .route("/projects/{id}/events", get(tasks::project_events))
        .route("/tasks/{id}", get(tasks::get_task))
        .merge(upload_route)
        .with_state(state)
}
