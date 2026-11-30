//! SCIM provisioning adapted from Gate's SCIM handlers. No SSO, login users or console roles.
//! Hosts mount administration behind admin authorization and provisioning behind its own token.
mod admin;
mod documents;
mod resources;
#[cfg(test)]
mod tests;

use crate::AppState;
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const BASE: &str = "/api/v1/tally/scim/v2";
const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const ENTERPRISE: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
#[derive(Clone, Debug)]
struct Directory {
    installation: Uuid,
    id: Uuid,
}
#[derive(Debug)]
struct ScimError {
    status: StatusCode,
    detail: String,
    kind: &'static str,
}
impl ScimError {
    fn bad(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalidValue", detail)
    }
    fn new(status: StatusCode, kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status,
            kind,
            detail: detail.into(),
        }
    }
    fn missing() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "",
            "Resource not found in this directory",
        )
    }
    fn internal(error: impl std::fmt::Display) -> Self {
        tracing::error!(%error, "SCIM operation failed");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "",
            "Directory operation failed",
        )
    }
}
impl From<sqlx::Error> for ScimError {
    fn from(error: sqlx::Error) -> Self {
        if matches!(&error, sqlx::Error::Database(e) if e.is_unique_violation()) {
            Self::new(
                StatusCode::CONFLICT,
                "uniqueness",
                "Name or externalId already exists in this directory",
            )
        } else {
            Self::internal(error)
        }
    }
}
impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        let mut value = json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":self.status.as_u16().to_string(),"detail":self.detail});
        if !self.kind.is_empty() {
            value["scimType"] = json!(self.kind);
        }
        (self.status, Json(value)).into_response()
    }
}
fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}
async fn authenticate(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ScimError> {
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.split_once(' '))
        .filter(|(kind, _)| kind.eq_ignore_ascii_case("bearer"))
        .map(|(_, v)| v);
    let denied = || {
        ScimError::new(
            StatusCode::UNAUTHORIZED,
            "",
            "A valid SCIM directory bearer token is required",
        )
    };
    let token = token
        .filter(|t| t.starts_with("tally_scim_") && t.len() == 75)
        .ok_or_else(denied)?;
    let installation = state
        .postgres
        .get_or_create_installation_identity()
        .await
        .map_err(ScimError::internal)?
        .installation_id;
    let id:Option<Uuid>=sqlx::query_scalar("UPDATE tally_directory_connections SET last_seen_at=now() WHERE installation_id=$1 AND enabled AND token_hash=$2 RETURNING id")
        .bind(installation).bind(token_hash(token)).fetch_optional(state.postgres.pool()).await?;
    let id = id.ok_or_else(denied)?;
    request
        .extensions_mut()
        .insert(Directory { installation, id });
    Ok(tally_store_postgres::with_audit_actor(format!("scim:{id}"), next.run(request)).await)
}
async fn media_type(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if response.status() != StatusCode::NO_CONTENT {
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/scim+json"),
        );
    }
    if response.status() == StatusCode::UNAUTHORIZED {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    response
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListParams {
    filter: Option<String>,
    start_index: Option<i64>,
    count: Option<i64>,
}
fn list_response(resources: Vec<Value>, total: i64, start: i64) -> Value {
    let mut result = json!({"schemas":[LIST],"totalResults":total,"startIndex":start,"itemsPerPage":resources.len()});
    result["Resources"] = Value::Array(resources);
    result
}
// Gate's equality-filter subset, with JSON string unescaping and case-insensitive operators.
fn eq_filter(filter: &str) -> Result<(String, String), ScimError> {
    let invalid = || {
        ScimError::new(
            StatusCode::BAD_REQUEST,
            "invalidFilter",
            "Only supported attribute eq \"value\" filters are available",
        )
    };
    let first = filter.find(char::is_whitespace).ok_or_else(invalid)?;
    let attribute = filter[..first].to_ascii_lowercase();
    let rest = filter[first..].trim_start();
    let split = rest.find(char::is_whitespace).ok_or_else(invalid)?;
    if !rest[..split].eq_ignore_ascii_case("eq") {
        return Err(invalid());
    }
    let value: String = serde_json::from_str(rest[split..].trim()).map_err(|_| invalid())?;
    Ok((attribute, value))
}
#[utoipa::path(get,path="/api/v1/tally/scim/v2/ServiceProviderConfig",tag="Standalone SCIM provisioning",responses((status=200,body=Value)),security(("scimBearer"=[])))]
async fn config() -> Json<Value> {
    Json(
        json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],"patch":{"supported":true},"bulk":{"supported":false,"maxOperations":0,"maxPayloadSize":0},"filter":{"supported":true,"maxResults":200},"changePassword":{"supported":false},"sort":{"supported":false},"etag":{"supported":false},"authenticationSchemes":[{"type":"oauthbearertoken","name":"Directory bearer token","description":"Per-directory token issued in Tally settings","primary":true}]}),
    )
}
#[utoipa::path(get,path="/api/v1/tally/scim/v2/ResourceTypes",tag="Standalone SCIM provisioning",responses((status=200,body=Value)),security(("scimBearer"=[])))]
async fn resource_types() -> Json<Value> {
    Json(list_response(
        vec![
            json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],"id":"User","name":"User","endpoint":"/Users","schema":USER,"schemaExtensions":[{"schema":ENTERPRISE,"required":false}]}),
            json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],"id":"Group","name":"Group","endpoint":"/Groups","schema":GROUP}),
        ],
        2,
        1,
    ))
}
/// Independent token-authenticated provisioning routes. Never put behind a browser-session gate.
pub fn router(state: AppState) -> Router {
    Router::new()
        .nest(
            BASE,
            Router::new()
                .route("/ServiceProviderConfig", get(config))
                .route("/ResourceTypes", get(resource_types))
                .route("/Schemas", get(documents::schemas))
                .route(
                    "/Users",
                    get(resources::list_users).post(resources::create_user),
                )
                .route(
                    "/Users/{id}",
                    get(resources::get_user)
                        .put(resources::replace_user)
                        .patch(resources::patch_user)
                        .delete(resources::delete_user),
                )
                .route(
                    "/Groups",
                    get(resources::list_groups).post(resources::create_group),
                )
                .route(
                    "/Groups/{id}",
                    get(resources::get_group)
                        .put(resources::replace_group)
                        .patch(resources::patch_group)
                        .delete(resources::delete_group),
                ),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            authenticate,
        ))
        .route_layer(axum::middleware::from_fn(media_type))
        .layer(axum::extract::DefaultBodyLimit::max(262_144))
        .with_state(state)
}
/// Configuration only. The embedding host MUST require administrator authorization for all paths.
pub fn admin_routes(state: AppState) -> Router {
    Router::new()
        .route(
            "/api/v1/tally/directory/connections",
            get(admin::list).post(admin::create),
        )
        .route(
            "/api/v1/tally/directory/connections/{id}/token",
            post(admin::rotate),
        )
        .route(
            "/api/v1/tally/directory/connections/{id}",
            axum::routing::delete(admin::disable),
        )
        .with_state(state)
        .layer(axum::middleware::from_fn(crate::rejections::as_problem))
}
async fn audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    action: &str,
    kind: &str,
    id: Uuid,
) -> Result<(), ScimError> {
    sqlx::query("INSERT INTO audit_log(audit_id,actor,action,entity_type,entity_id,detail) VALUES($1,$2,$3,$4,$5,'{}')")
        .bind(Uuid::now_v7()).bind(tally_store_postgres::audit_actor()).bind(action).bind(kind).bind(id.to_string()).execute(&mut **tx).await?;
    Ok(())
}

#[derive(utoipa::OpenApi)]
#[openapi(paths(
    admin::list,
    admin::create,
    admin::rotate,
    admin::disable,
    config,
    resource_types,
    documents::schemas,
    resources::list_users,
    resources::create_user,
    resources::get_user,
    resources::replace_user,
    resources::patch_user,
    resources::delete_user,
    resources::list_groups,
    resources::create_group,
    resources::get_group,
    resources::replace_group,
    resources::patch_group,
    resources::delete_group
))]
struct ScimApiDoc;
pub(crate) fn openapi() -> utoipa::openapi::OpenApi {
    use utoipa::OpenApi;
    use utoipa::openapi::security::{Http, HttpAuthScheme, SecurityScheme};
    let mut doc = ScimApiDoc::openapi();
    doc.components
        .get_or_insert_with(Default::default)
        .add_security_scheme(
            "scimBearer",
            SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)),
        );
    doc
}
