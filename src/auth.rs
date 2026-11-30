use crate::db::connect_db;
use crate::error::AppError;
use crate::state::AppState;
use argon2::{
    password_hash::{
        rand_core::{OsRng, RngCore},
        PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
    },
    Argon2,
};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: i64,
    pub exp: usize,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub user_id: i64,
    pub is_admin: bool,
    pub must_change_password: bool,
}

pub struct AuthUser(pub AuthenticatedUser);
pub struct AdminUser(pub AuthenticatedUser);
pub struct PasswordChangeAuthUser(pub AuthenticatedUser);
pub struct SseAuthUser(pub AuthenticatedUser);

static DUMMY_HASH: OnceLock<String> = OnceLock::new();

pub fn dummy_password_hash() -> &'static str {
    DUMMY_HASH.get_or_init(|| {
        hash_password(b"froosh-timing-mitigation-dummy-secret")
            .expect("failed to generate dummy argon2 hash")
    })
}

pub fn generate_random_secret() -> Vec<u8> {
    let mut bytes = vec![0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn hash_password(password: &[u8]) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    let password_hash = Argon2::default()
        .hash_password(password, &salt)?
        .to_string();

    Ok(password_hash)
}

pub async fn hash_password_async(password: String) -> Result<String, AppError> {
    tokio::task::spawn_blocking(move || hash_password(password.as_bytes()))
        .await
        .map_err(|e| AppError::internal(format!("Password hashing task failed: {}", e)))?
        .map_err(|e| AppError::internal(format!("Password hashing failed: {}", e)))
}

pub fn verify_password(
    password: &[u8],
    password_hash: &str,
) -> Result<(), argon2::password_hash::Error> {
    let parsed_hash = PasswordHash::new(password_hash)?;
    Argon2::default().verify_password(password, &parsed_hash)?;
    Ok(())
}

pub async fn verify_password_async(password: String, password_hash: String) -> Result<bool, AppError> {
    tokio::task::spawn_blocking(move || verify_password(password.as_bytes(), &password_hash).is_ok())
        .await
        .map_err(|e| AppError::internal(format!("Password verification task failed: {}", e)))
}

pub fn generate_token(user_id: i64, secret: &[u8]) -> Result<String, jsonwebtoken::errors::Error> {
    let expiration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as usize
        + 86400 * 7; // 7 days

    let claims = Claims {
        sub: user_id,
        exp: expiration,
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret),
    )
}

pub fn verify_token(token: &str, secret: &[u8]) -> Result<i64, jsonwebtoken::errors::Error> {
    let token_data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret),
        &Validation::default(),
    )?;

    Ok(token_data.claims.sub)
}

fn extract_bearer_token(parts: &Parts) -> Option<&str> {
    parts
        .headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
}

fn extract_query_token(parts: &Parts) -> Option<&str> {
    parts.uri.query().and_then(|q| {
        q.split('&').find_map(|pair| {
            let mut kv = pair.splitn(2, '=');
            if kv.next() == Some("token") {
                kv.next()
            } else {
                None
            }
        })
    })
}

async fn resolve_user(
    token: Option<&str>,
    state: &Arc<AppState>,
    allow_must_change_password: bool,
) -> Result<AuthenticatedUser, AppError> {
    let token = token.ok_or_else(|| AppError::unauthorized("Missing or invalid authorization token"))?;
    let user_id = verify_token(token, &state.jwt_secret)
        .map_err(|_| AppError::unauthorized("Missing or invalid authorization token"))?;

    let conn = connect_db(&state.db).await?;
    let mut rows = conn
        .query(
            "SELECT COALESCE(is_admin, 0), COALESCE(must_change_password, 0) FROM users WHERE id = ?1;",
            [user_id],
        )
        .await?;

    let row = rows
        .next()
        .await?
        .ok_or_else(|| AppError::unauthorized("Missing or invalid authorization token"))?;

    let is_admin: i64 = row.get(0).unwrap_or(0);
    let must_change_password: i64 = row.get(1).unwrap_or(0);

    let user = AuthenticatedUser {
        user_id,
        is_admin: is_admin != 0,
        must_change_password: must_change_password != 0,
    };

    if user.must_change_password && !allow_must_change_password {
        return Err(AppError::forbidden(
            "Password change required before accessing this resource",
        ));
    }

    Ok(user)
}

impl FromRequestParts<Arc<AppState>> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let user = resolve_user(extract_bearer_token(parts), state, false).await?;
        Ok(AuthUser(user))
    }
}

impl FromRequestParts<Arc<AppState>> for AdminUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let user = resolve_user(extract_bearer_token(parts), state, false).await?;
        if !user.is_admin {
            return Err(AppError::forbidden("Administrator privileges required"));
        }
        Ok(AdminUser(user))
    }
}

impl FromRequestParts<Arc<AppState>> for PasswordChangeAuthUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let user = resolve_user(extract_bearer_token(parts), state, true).await?;
        Ok(PasswordChangeAuthUser(user))
    }
}

impl FromRequestParts<Arc<AppState>> for SseAuthUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_bearer_token(parts).or_else(|| extract_query_token(parts));
        let user = resolve_user(token, state, false).await?;
        Ok(SseAuthUser(user))
    }
}
