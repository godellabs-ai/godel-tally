//! Per-computer upload credentials for `tally scan --watch`.
//!
//! A login lasts 12 hours, so a watcher that runs for weeks cannot use one. At the first scan
//! the signed-in client mints a credential bound to that computer's local-host source. It can
//! only fetch signatures, send snapshots and send heartbeats for that source; it is stored as a
//! SHA-256 hash, and it stops working when revoked or when the source is deleted.
use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{ApiResult, AuthState, current_user, db_error, error, random_token, token_hash};

pub(crate) const HEADER: &str = "x-tally-local-host-token";
const PREFIX: &str = "tlh_";
const CONNECTOR_TYPE: &str = "local_host_v1";

/// What a credential may do: read the signatures it scans with and report its own source.
fn credential_route(method: &Method, path: &str) -> bool {
    matches!(
        (method.as_str(), path),
        ("GET", "/api/v1/tally/local-host/signatures")
            | (
                "POST",
                "/api/v1/tally/local-host/snapshots" | "/api/v1/tally/local-host/heartbeat"
            )
    )
}

/// The source a presented credential may write to. `None` when no credential was presented.
pub(crate) async fn authorize(
    state: &AuthState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> Option<Result<Uuid, Response>> {
    let token = headers.get(HEADER)?;
    if !credential_route(method, path) {
        return Some(Err(error(
            StatusCode::FORBIDDEN,
            "A computer credential can only send scans",
        )
        .into_response()));
    }
    let Some(token) = token
        .to_str()
        .ok()
        .filter(|t| t.len() == PREFIX.len() + 64 && t.starts_with(PREFIX))
    else {
        return Some(Err(revoked()));
    };
    let source: Result<Option<Uuid>, _> = sqlx::query_scalar(
        "UPDATE tally_local_host_credentials c SET last_used_at = now()
         FROM connector_states s
         WHERE c.token_hash = $1 AND c.revoked_at IS NULL
           AND s.connector_instance_id = c.source_id AND s.connector_type = $2
         RETURNING c.source_id",
    )
    .bind(token_hash(token))
    .bind(CONNECTOR_TYPE)
    .fetch_optional(&state.pool)
    .await;
    Some(match source {
        Ok(Some(source)) => Ok(source),
        Ok(None) => Err(revoked()),
        Err(cause) => Err(db_error(cause).into_response()),
    })
}

fn revoked() -> Response {
    error(
        StatusCode::UNAUTHORIZED,
        "This computer's credential was revoked or its scans were deleted",
    )
    .into_response()
}

/// Whether a computer has an active credential, which is what "watching" means. The server
/// watches the computer it runs on only while this holds for its own source.
pub(crate) async fn watching(pool: &sqlx::PgPool, source_id: Uuid) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM tally_local_host_credentials WHERE source_id = $1 AND revoked_at IS NULL)",
    )
    .bind(source_id)
    .fetch_one(pool)
    .await
    .unwrap_or(false)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MintInput {
    source_id: Uuid,
    /// The computer's device key and account, which hash to `source_id`. Members must send
    /// them, so knowing another computer's source ID is not enough to take over its watcher.
    #[serde(default)]
    device_key: Option<String>,
    #[serde(default)]
    account: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct Minted {
    source_id: Uuid,
    /// Shown once; only its hash is stored.
    token: String,
}

/// Mints the credential for a computer that has already sent a scan. Any earlier credential
/// for the same computer stops working. Administrators may mint for any scanned computer
/// (the console does so for the computer Tally runs on); members must prove the computer.
pub(crate) async fn mint(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(input): Json<MintInput>,
) -> ApiResult<Json<Minted>> {
    let user = current_user(&state, &headers).await?;
    let token = format!("{PREFIX}{}", random_token()?);
    let mut tx = state.pool.begin().await.map_err(db_error)?;
    let installation: Option<Uuid> = sqlx::query_scalar(
        "SELECT installation_id FROM connector_states WHERE connector_instance_id = $1 AND connector_type = $2",
    )
    .bind(input.source_id)
    .bind(CONNECTOR_TYPE)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?;
    let Some(installation) = installation else {
        return Err(error(
            StatusCode::NOT_FOUND,
            "Send a scan from this computer first",
        ));
    };
    let proven = matches!((&input.device_key, &input.account), (Some(key), Some(account))
        if tally_core::local_host_source_id(tally_api::local_host::source_namespace(installation), key, account) == input.source_id);
    if user.role != "admin" && !proven {
        return Err(error(
            StatusCode::FORBIDDEN,
            "Only this computer or an administrator can start watching it",
        ));
    }
    sqlx::query("UPDATE tally_local_host_credentials SET revoked_at = now() WHERE source_id = $1 AND revoked_at IS NULL")
        .bind(input.source_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query("INSERT INTO tally_local_host_credentials (token_hash, source_id, created_by) VALUES ($1, $2, $3)")
        .bind(token_hash(&token))
        .bind(input.source_id)
        .bind(user.id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    super::audit(
        &mut *tx,
        &user.email,
        "local_host.credential_issued",
        input.source_id,
        serde_json::json!({}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(Minted {
        source_id: input.source_id,
        token,
    }))
}

#[derive(Serialize, sqlx::FromRow)]
pub(crate) struct CredentialView {
    source_id: Uuid,
    created_by: String,
    created_at: chrono::DateTime<chrono::Utc>,
    last_used_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Computers with an active credential. Administrators see all; members see their own.
pub(crate) async fn list(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<CredentialView>>> {
    let user = current_user(&state, &headers).await?;
    let rows = sqlx::query_as::<_, CredentialView>(
        "SELECT c.source_id, u.email AS created_by, c.created_at, c.last_used_at
         FROM tally_local_host_credentials c JOIN tally_auth_users u ON u.user_id = c.created_by
         WHERE c.revoked_at IS NULL AND ($1 OR c.created_by = $2)
         ORDER BY c.created_at",
    )
    .bind(user.role == "admin")
    .bind(user.id)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(rows))
}

/// Stops a computer's watcher. Administrators may revoke any credential; members their own.
pub(crate) async fn revoke(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(source_id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let user = current_user(&state, &headers).await?;
    let revoked = sqlx::query(
        "UPDATE tally_local_host_credentials SET revoked_at = now()
         WHERE source_id = $1 AND revoked_at IS NULL AND ($2 OR created_by = $3)",
    )
    .bind(source_id)
    .bind(user.role == "admin")
    .bind(user.id)
    .execute(&state.pool)
    .await
    .map_err(db_error)?
    .rows_affected();
    if revoked == 0 {
        return Err(error(
            StatusCode::NOT_FOUND,
            "No active credential for this computer",
        ));
    }
    super::audit(
        &state.pool,
        &user.email,
        "local_host.credential_revoked",
        source_id,
        serde_json::json!({}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_credential_reaches_only_the_scan_routes() {
        assert!(credential_route(
            &Method::POST,
            "/api/v1/tally/local-host/snapshots"
        ));
        assert!(credential_route(
            &Method::POST,
            "/api/v1/tally/local-host/heartbeat"
        ));
        assert!(credential_route(
            &Method::GET,
            "/api/v1/tally/local-host/signatures"
        ));
        for (method, path) in [
            (Method::GET, "/api/v1/tally/ai-inventory"),
            (Method::POST, "/api/v1/tally/local-host/self-scan"),
            (Method::POST, "/api/v1/tally/imports"),
            (Method::GET, "/api/v1/tally/local-host/snapshots"),
            (Method::DELETE, "/api/v1/tally/connectors/x"),
        ] {
            assert!(!credential_route(&method, path), "{method} {path}");
        }
    }
}
