use axum::http::HeaderMap;
use nexlink_security::hash_secret_token;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::error::AppError;

#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    pub session_id: Uuid,
    pub device_id: Uuid,
}

pub fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    raw.strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub async fn authenticate_token(
    pool: &PgPool,
    raw_token: &str,
) -> Result<AuthenticatedSession, AppError> {
    let token_hash = hash_secret_token(raw_token);
    let row = sqlx::query(
        r#"
        SELECT s.id, s.device_id, s.room_id, s.expires_at
        FROM sessions s
        INNER JOIN devices d ON d.id = s.device_id
        WHERE s.token_hash = $1
          AND s.revoked_at IS NULL
          AND s.expires_at > NOW()
          AND d.revoked_at IS NULL
        "#,
    )
    .bind(&token_hash)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Err(AppError::unauthorized(
            "invalid_session",
            "missing, expired, or revoked session token",
        ));
    };

    Ok(AuthenticatedSession {
        session_id: row.try_get("id")?,
        device_id: row.try_get("device_id")?,
    })
}

pub async fn authenticate_headers(
    pool: &PgPool,
    headers: &HeaderMap,
) -> Result<AuthenticatedSession, AppError> {
    let token = extract_bearer_token(headers).ok_or_else(|| {
        AppError::unauthorized("missing_token", "Authorization Bearer token is required")
    })?;
    authenticate_token(pool, token).await
}
