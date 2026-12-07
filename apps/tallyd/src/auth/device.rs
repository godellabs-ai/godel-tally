//! Browser sign-in for the terminal, so `tally login` needs no password typed into it.
//!
//! The terminal asks for a request and gets two things: a long secret it keeps (and polls
//! with), and a short code it shows to the person. The person opens the link in a browser where
//! they are already signed in, checks the code matches, and approves. The terminal's next poll
//! returns its own 12-hour session, exactly as a password sign-in would.
//!
//! What keeps this safe:
//! - Approving needs a signed-in web session, so the short code alone grants nothing.
//! - The secret is 256 random bits, stored only as a hash, and works once.
//! - Requests expire after ten minutes; the short code is drawn from 20 letters (8 of them) and
//!   every lookup spends the client's credential budget, so it cannot be guessed in that time.
//! - Waiting requests are capped overall and per client address.
//! - Requesting, approving, denying and signing in are all audited.
use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use sqlx::Row;
use uuid::Uuid;

use super::{
    ApiResult, AuthState, ClientIp, UserView, audit, current_user, db_error, error, issue_session,
    random_token, token_hash,
};

/// How long a request can wait for approval.
const LIFETIME_SECONDS: i32 = 600;
/// How often the terminal is asked to check.
const POLL_SECONDS: u64 = 2;
/// No vowels, so a code never spells a word; no digits, so none look like letters.
const ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
const MAX_WAITING: i64 = 200;
const MAX_WAITING_PER_CLIENT: i64 = 10;

/// `XXXX-XXXX` from secure randomness, without modulo bias.
fn new_user_code() -> ApiResult<String> {
    let mut letters = String::with_capacity(9);
    let limit = 256 - 256 % ALPHABET.len();
    while letters.chars().filter(|c| *c != '-').count() < 8 {
        let mut bytes = [0_u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| {
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Secure randomness unavailable",
            )
        })?;
        for byte in bytes {
            if usize::from(byte) < limit && letters.chars().filter(|c| *c != '-').count() < 8 {
                if letters.len() == 4 {
                    letters.push('-');
                }
                letters.push(char::from(ALPHABET[usize::from(byte) % ALPHABET.len()]));
            }
        }
    }
    Ok(letters)
}

/// The code as typed or pasted (any case, with or without the dash or spaces), in canonical form.
fn normalize_code(input: &str) -> Option<String> {
    let letters: String = input
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (letters.len() == 8 && letters.bytes().all(|b| ALPHABET.contains(&b)))
        .then(|| format!("{}-{}", &letters[..4], &letters[4..]))
}

/// A computer name safe to show in a page: no control characters, at most 64 characters.
fn clean_label(input: &str) -> String {
    let label: String = input.chars().filter(|c| !c.is_control()).take(64).collect();
    let label = label.trim();
    if label.is_empty() {
        "a terminal".to_owned()
    } else {
        label.to_owned()
    }
}

fn invalid_code() -> (StatusCode, Json<serde_json::Value>) {
    error(
        StatusCode::NOT_FOUND,
        "This code is not valid any more. Run `tally login` again to get a new one.",
    )
}

#[derive(Deserialize, Default)]
pub(crate) struct StartInput {
    #[serde(default)]
    label: String,
}

/// `POST /api/v1/auth/device`: the terminal asks to be signed in.
pub(crate) async fn start(
    State(state): State<Arc<AuthState>>,
    Extension(ClientIp(client)): Extension<ClientIp>,
    input: Result<Json<StartInput>, JsonRejection>,
) -> ApiResult<Json<serde_json::Value>> {
    let label = clean_label(&input.map(|Json(i)| i.label).unwrap_or_default());
    // Old, finished requests go; recent ones stay so a late poll can say what happened.
    sqlx::query(
        "DELETE FROM tally_auth_device_codes WHERE expires_at <= NOW() - INTERVAL '1 hour'",
    )
    .execute(&state.pool)
    .await
    .map_err(db_error)?;
    let row = sqlx::query(
        "SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE client_ip = $1) AS mine
         FROM tally_auth_device_codes WHERE status = 'pending' AND expires_at > NOW()",
    )
    .bind(client.to_string())
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;
    let (total, mine): (i64, i64) = (row.get("total"), row.get("mine"));
    if total >= MAX_WAITING || mine >= MAX_WAITING_PER_CLIENT {
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many sign-in requests are waiting. Try again in a few minutes.",
        ));
    }
    let device_code = random_token()?;
    let mut user_code = String::new();
    for _ in 0..8 {
        user_code = new_user_code()?;
        let inserted = sqlx::query(
            "INSERT INTO tally_auth_device_codes (device_hash, user_code, label, client_ip, expires_at)
             VALUES ($1, $2, $3, $4, NOW() + make_interval(secs => $5))
             ON CONFLICT (user_code) DO NOTHING",
        )
        .bind(token_hash(&device_code))
        .bind(&user_code)
        .bind(&label)
        .bind(client.to_string())
        .bind(f64::from(LIFETIME_SECONDS))
        .execute(&state.pool)
        .await
        .map_err(db_error)?;
        if inserted.rows_affected() == 1 {
            audit(
                &state.pool,
                "system",
                "auth.device.requested",
                &user_code,
                serde_json::json!({ "client": client.to_string(), "label": label }),
            )
            .await?;
            return Ok(Json(serde_json::json!({
                "device_code": device_code,
                "user_code": user_code,
                "verification_path": format!("/connect-terminal?code={user_code}"),
                "expires_in": LIFETIME_SECONDS,
                "interval": POLL_SECONDS,
            })));
        }
    }
    let _ = user_code;
    Err(error(
        StatusCode::SERVICE_UNAVAILABLE,
        "Could not create a sign-in code. Try again.",
    ))
}

#[derive(Deserialize)]
pub(crate) struct TokenInput {
    device_code: String,
}

/// `POST /api/v1/auth/device/token`: the terminal asks whether it has been approved yet.
/// `202` while waiting; the session (as for a password sign-in) once approved.
pub(crate) async fn token(
    State(state): State<Arc<AuthState>>,
    Extension(ClientIp(client)): Extension<ClientIp>,
    input: Result<Json<TokenInput>, JsonRejection>,
) -> ApiResult<Response> {
    let Json(input) =
        input.map_err(|_| error(StatusCode::BAD_REQUEST, "Invalid sign-in request"))?;
    if input.device_code.len() != 64 || !input.device_code.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(error(StatusCode::BAD_REQUEST, "Invalid sign-in request"));
    }
    let hash = token_hash(&input.device_code);
    let mut tx = state.pool.begin().await.map_err(db_error)?;
    // Approved and not yet collected: collect it, once.
    let approved: Option<(Uuid, String, String)> = sqlx::query(
        "UPDATE tally_auth_device_codes SET status = 'used'
         WHERE device_hash = $1 AND status = 'approved' AND expires_at > NOW()
         RETURNING user_id, label, user_code",
    )
    .bind(&hash)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?
    .map(|row| (row.get("user_id"), row.get("label"), row.get("user_code")));
    if let Some((user_id, label, user_code)) = approved {
        let user = sqlx::query(
            "SELECT user_id, email, display_name, first_name, last_name, role
             FROM tally_auth_users WHERE user_id = $1 AND disabled_at IS NULL",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?
        .ok_or_else(|| error(StatusCode::FORBIDDEN, "This account is disabled"))?;
        let user = UserView {
            id: user.get("user_id"),
            email: user.get("email"),
            display_name: user.get("display_name"),
            first_name: user.get("first_name"),
            last_name: user.get("last_name"),
            role: user.get("role"),
        };
        audit(
            &mut *tx,
            &user.email,
            "auth.signed_in",
            user.id,
            serde_json::json!({
                "client": client.to_string(),
                "method": "browser",
                "label": label,
                "user_code": user_code,
            }),
        )
        .await?;
        let response = issue_session(&mut tx, user).await?;
        tx.commit().await.map_err(db_error)?;
        return Ok(response);
    }
    tx.commit().await.map_err(db_error)?;
    let row = sqlx::query(
        "SELECT status, expires_at > NOW() AS live FROM tally_auth_device_codes WHERE device_hash = $1",
    )
    .bind(&hash)
    .fetch_optional(&state.pool)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Err(error(
            StatusCode::NOT_FOUND,
            "That sign-in request was not found. Run `tally login` again.",
        ));
    };
    let (status, live): (String, bool) = (row.get("status"), row.get("live"));
    match (status.as_str(), live) {
        ("pending", true) => Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({ "status": "pending" })),
        )
            .into_response()),
        ("denied", _) => Err(error(
            StatusCode::FORBIDDEN,
            "The sign-in was denied in the browser.",
        )),
        ("used", _) => Err(error(
            StatusCode::GONE,
            "That sign-in was already used. Run `tally login` again.",
        )),
        _ => Err(error(
            StatusCode::GONE,
            "The sign-in link expired. Run `tally login` again.",
        )),
    }
}

/// `GET /api/v1/auth/device/{code}`: what the approval page shows. Needs a web session.
pub(crate) async fn info(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(code): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = current_user(&state, &headers).await?;
    let code = normalize_code(&code).ok_or_else(invalid_code)?;
    let row = sqlx::query(
        "SELECT label, client_ip, created_at, expires_at, status, expires_at > NOW() AS live
         FROM tally_auth_device_codes WHERE user_code = $1",
    )
    .bind(&code)
    .fetch_optional(&state.pool)
    .await
    .map_err(db_error)?
    .ok_or_else(invalid_code)?;
    let status: String = row.get("status");
    let live: bool = row.get("live");
    let shown = if status == "pending" && !live {
        "expired".to_owned()
    } else {
        status
    };
    Ok(Json(serde_json::json!({
        "user_code": code,
        "label": row.get::<String, _>("label"),
        "client_ip": row.get::<String, _>("client_ip"),
        "created_at": row.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
        "expires_at": row.get::<chrono::DateTime<chrono::Utc>, _>("expires_at"),
        "status": shown,
        "signed_in_as": user.email,
    })))
}

async fn decide(
    state: &AuthState,
    headers: &HeaderMap,
    code: &str,
    approve: bool,
) -> ApiResult<Json<serde_json::Value>> {
    let user = current_user(state, headers).await?;
    let code = normalize_code(code).ok_or_else(invalid_code)?;
    let new_status = if approve { "approved" } else { "denied" };
    let row = sqlx::query(
        "UPDATE tally_auth_device_codes SET status = $2, user_id = $3, decided_at = NOW()
         WHERE user_code = $1 AND status = 'pending' AND expires_at > NOW()
         RETURNING label, client_ip",
    )
    .bind(&code)
    .bind(new_status)
    .bind(user.id)
    .fetch_optional(&state.pool)
    .await
    .map_err(db_error)?
    .ok_or_else(invalid_code)?;
    audit(
        &state.pool,
        &user.email,
        if approve {
            "auth.device.approved"
        } else {
            "auth.device.denied"
        },
        user.id,
        serde_json::json!({
            "user_code": code,
            "label": row.get::<String, _>("label"),
            "client": row.get::<String, _>("client_ip"),
        }),
    )
    .await?;
    Ok(Json(serde_json::json!({ "status": new_status })))
}

/// `POST /api/v1/auth/device/{code}/approve`
pub(crate) async fn approve(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(code): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    decide(&state, &headers, &code, true).await
}

/// `POST /api/v1/auth/device/{code}/deny`
pub(crate) async fn deny(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Path(code): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    decide(&state, &headers, &code, false).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_code_is_eight_unambiguous_letters_with_a_dash() {
        for _ in 0..200 {
            let code = new_user_code().unwrap();
            assert_eq!(code.len(), 9, "{code}");
            assert_eq!(code.as_bytes()[4], b'-', "{code}");
            assert!(
                code.bytes()
                    .filter(|b| *b != b'-')
                    .all(|b| ALPHABET.contains(&b)),
                "{code}"
            );
            assert_eq!(normalize_code(&code).as_deref(), Some(code.as_str()));
        }
        let different: std::collections::HashSet<String> =
            (0..50).map(|_| new_user_code().unwrap()).collect();
        assert!(different.len() > 45, "codes should not repeat");
    }

    #[test]
    fn a_typed_code_is_accepted_in_any_form_and_nothing_else_is() {
        for typed in ["wdjb-mjht", "WDJBMJHT", " wdjb mjht ", "Wdjb-Mjht"] {
            // W D J B M J H T are all in the alphabet.
            assert_eq!(
                normalize_code(typed).as_deref(),
                Some("WDJB-MJHT"),
                "{typed}"
            );
        }
        for bad in [
            "",
            "WDJB",
            "WDJB-MJH",
            "WDJB-MJHTT",
            "AEIO-UAEI",
            "1234-5678",
            "WDJB-MJH!",
        ] {
            assert!(normalize_code(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_computer_name_is_made_safe_to_show() {
        assert_eq!(clean_label("  mangesh-mac  "), "mangesh-mac");
        assert_eq!(clean_label(""), "a terminal");
        assert_eq!(clean_label("\u{0007}\n\t"), "a terminal");
        assert_eq!(clean_label(&"x".repeat(500)).len(), 64);
        assert_eq!(clean_label("a\u{0000}b\nc"), "abc");
    }
}
