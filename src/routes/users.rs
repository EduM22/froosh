use crate::auth::{
    dummy_password_hash, generate_token, hash_password_async, verify_password_async, AdminUser,
    PasswordChangeAuthUser,
};
use crate::db::connect_db;
use crate::error::AppError;
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const MIN_PASSWORD_LEN: usize = 8;

#[derive(Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub is_admin: bool,
}

#[derive(Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub must_change_password: bool,
    pub is_admin: bool,
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub new_password: String,
    #[serde(default)]
    pub current_password: Option<String>,
}

fn validate_email(email: &str) -> Result<String, AppError> {
    let trimmed = email.trim().to_lowercase();
    if trimmed.is_empty() || !trimmed.contains('@') || trimmed.starts_with('@') || trimmed.ends_with('@') {
        return Err(AppError::bad_request("Please provide a valid email address"));
    }
    Ok(trimmed)
}

fn validate_password(password: &str) -> Result<(), AppError> {
    if password.trim().len() < MIN_PASSWORD_LEN {
        return Err(AppError::bad_request(format!(
            "Password must be at least {} characters long",
            MIN_PASSWORD_LEN
        )));
    }
    Ok(())
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<LoginRequest>,
) -> Result<impl IntoResponse, AppError> {
    let email = payload.email.trim().to_lowercase();
    let conn = connect_db(&state.db).await?;

    let mut rows = conn
        .query(
            "SELECT id, password, COALESCE(must_change_password, 0), COALESCE(is_admin, 0)
             FROM users
             WHERE LOWER(email) = ?1;",
            [email],
        )
        .await?;

    let row = rows.next().await?;

    let (user_id, stored_hash, must_change_password, is_admin, user_found) = match row {
        Some(r) => {
            let user_id: i64 = r.get(0)?;
            let stored_hash: String = r.get(1)?;
            let must_change_raw: i64 = r.get(2).unwrap_or(0);
            let is_admin_raw: i64 = r.get(3).unwrap_or(0);
            (user_id, stored_hash, must_change_raw != 0, is_admin_raw != 0, true)
        }
        None => {
            // Run Argon2 against a dummy hash to equalize response latency and hinder user enumeration
            (0, dummy_password_hash().to_string(), false, false, false)
        }
    };

    let valid = verify_password_async(payload.password, stored_hash).await?;

    if !user_found || !valid {
        return Err(AppError::unauthorized("Invalid credentials"));
    }

    let token = generate_token(user_id, &state.jwt_secret)
        .map_err(|e| AppError::internal(format!("Token generation error: {}", e)))?;

    Ok((
        StatusCode::OK,
        Json(LoginResponse {
            token,
            must_change_password,
            is_admin,
        }),
    ))
}

pub async fn create_user(
    AdminUser(_admin): AdminUser,
    State(state): State<Arc<AppState>>,
    Json(payload): Json<RegisterRequest>,
) -> Result<impl IntoResponse, AppError> {
    let email = validate_email(&payload.email)?;
    validate_password(&payload.password)?;

    let name = payload
        .name
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| email.clone());

    let conn = connect_db(&state.db).await?;

    let mut rows = conn
        .query("SELECT COUNT(*) FROM users WHERE LOWER(email) = ?1;", [email.clone()])
        .await?;

    if let Some(row) = rows.next().await? {
        let count: i64 = row.get(0).unwrap_or(0);
        if count > 0 {
            return Err(AppError::conflict("User with this email already exists"));
        }
    }

    let password_hash = hash_password_async(payload.password).await?;
    let is_admin_val: i64 = if payload.is_admin { 1 } else { 0 };

    conn.execute(
        "INSERT INTO users (name, email, password, must_change_password, is_admin) VALUES (?1, ?2, ?3, 1, ?4);",
        libsql::params![name, email, password_hash, is_admin_val],
    )
    .await?;

    Ok((StatusCode::CREATED, "User created successfully"))
}

pub async fn change_password(
    PasswordChangeAuthUser(user): PasswordChangeAuthUser,
    State(state): State<Arc<AppState>>,
    Json(payload): Json<ChangePasswordRequest>,
) -> Result<impl IntoResponse, AppError> {
    validate_password(&payload.new_password)?;

    let conn = connect_db(&state.db).await?;

    // Require current_password for voluntary password changes (when must_change_password is false)
    if !user.must_change_password {
        let current = payload
            .current_password
            .ok_or_else(|| AppError::bad_request("Current password is required"))?;

        let mut rows = conn
            .query("SELECT password FROM users WHERE id = ?1;", [user.user_id])
            .await?;
        let row = rows
            .next()
            .await?
            .ok_or_else(|| AppError::unauthorized("User not found"))?;
        let stored_hash: String = row.get(0)?;

        let matches = verify_password_async(current, stored_hash).await?;
        if !matches {
            return Err(AppError::unauthorized("Current password is incorrect"));
        }
    }

    let password_hash = hash_password_async(payload.new_password).await?;

    conn.execute(
        "UPDATE users SET password = ?1, must_change_password = 0 WHERE id = ?2;",
        libsql::params![password_hash, user.user_id],
    )
    .await?;

    Ok((StatusCode::OK, "Password updated successfully"))
}
