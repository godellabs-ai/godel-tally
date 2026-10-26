use super::{AppState, BASE, ScimError, audit, token_hash};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Create {
    name: String,
}
async fn installation(state: &AppState) -> Result<Uuid, ScimError> {
    Ok(state
        .postgres
        .get_or_create_installation_identity()
        .await
        .map_err(ScimError::internal)?
        .installation_id)
}
#[utoipa::path(get,path="/api/v1/tally/directory/connections",tag="Standalone directory administration",responses((status=200,body=Value),(status=403,description="Administrator required")))]
pub(super) async fn list(State(state): State<AppState>) -> Result<Json<Value>, ScimError> {
    let installation = installation(&state).await?;
    let items:Vec<(Value,)>=sqlx::query_as("SELECT jsonb_build_object('id',c.id,'name',c.name,'enabled',c.enabled,'token_prefix',c.token_prefix,'last_seen_at',c.last_seen_at,'updated_at',c.updated_at,'users',(SELECT count(*) FROM tally_directory_resources r WHERE r.installation_id=c.installation_id AND r.connection_id=c.id AND r.kind='User' AND r.deleted_at IS NULL),'groups',(SELECT count(*) FROM tally_directory_resources r WHERE r.installation_id=c.installation_id AND r.connection_id=c.id AND r.kind='Group' AND r.deleted_at IS NULL),'departments',(SELECT count(DISTINCT r.document#>>'{urn:ietf:params:scim:schemas:extension:enterprise:2.0:User,department}') FROM tally_directory_resources r WHERE r.installation_id=c.installation_id AND r.connection_id=c.id AND r.kind='User' AND r.deleted_at IS NULL AND r.document->>'active'='true')) FROM tally_directory_connections c WHERE c.installation_id=$1 ORDER BY c.created_at,c.id")
        .bind(installation).fetch_all(state.postgres.pool()).await?;
    Ok(Json(
        json!({"items":items.into_iter().map(|v|v.0).collect::<Vec<_>>(),"base_url":BASE}),
    ))
}
fn token() -> Result<String, ScimError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(ScimError::internal)?;
    Ok(format!("tally_scim_{}", hex::encode(bytes)))
}
fn issued(id: Uuid, token: &str) -> (HeaderMap, Json<Value>) {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (
        headers,
        Json(json!({"id":id,"token":token,"base_url":BASE})),
    )
}
#[utoipa::path(post,path="/api/v1/tally/directory/connections",tag="Standalone directory administration",request_body=Create,responses((status=201,body=Value),(status=403,description="Administrator required")))]
pub(super) async fn create(
    State(state): State<AppState>,
    Json(body): Json<Create>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), ScimError> {
    let name = body.name.trim();
    if name.is_empty() || name.len() > 120 || name.chars().any(char::is_control) {
        return Err(ScimError::bad(
            "A directory name of 1 to 120 characters is required",
        ));
    }
    let installation = installation(&state).await?;
    let id = Uuid::now_v7();
    let token = token()?;
    let mut tx = state.postgres.pool().begin().await?;
    sqlx::query("INSERT INTO tally_directory_connections(installation_id,id,name,token_hash,token_prefix) VALUES($1,$2,$3,$4,$5)")
        .bind(installation).bind(id).bind(name).bind(token_hash(&token)).bind(&token[..19]).execute(&mut *tx).await?;
    audit(&mut tx, "directory.created", "directory", id).await?;
    tx.commit().await?;
    let (headers, body) = issued(id, &token);
    Ok((StatusCode::CREATED, headers, body))
}
#[utoipa::path(post,path="/api/v1/tally/directory/connections/{id}/token",tag="Standalone directory administration",params(("id"=Uuid,Path)),responses((status=200,body=Value),(status=403,description="Administrator required")))]
pub(super) async fn rotate(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<(HeaderMap, Json<Value>), ScimError> {
    let installation = installation(&state).await?;
    let token = token()?;
    let mut tx = state.postgres.pool().begin().await?;
    let changed=sqlx::query("UPDATE tally_directory_connections SET enabled=true,token_hash=$3,token_prefix=$4,updated_at=now() WHERE installation_id=$1 AND id=$2")
        .bind(installation).bind(id).bind(token_hash(&token)).bind(&token[..19]).execute(&mut *tx).await?.rows_affected();
    if changed == 0 {
        return Err(ScimError::missing());
    }
    audit(&mut tx, "directory.token_rotated", "directory", id).await?;
    tx.commit().await?;
    Ok(issued(id, &token))
}
#[utoipa::path(delete,path="/api/v1/tally/directory/connections/{id}",tag="Standalone directory administration",params(("id"=Uuid,Path)),responses((status=204,description="Disconnected; data retained"),(status=403,description="Administrator required")))]
pub(super) async fn disable(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ScimError> {
    let installation = installation(&state).await?;
    let mut tx = state.postgres.pool().begin().await?;
    let changed=sqlx::query("UPDATE tally_directory_connections SET enabled=false,token_hash=NULL,token_prefix=NULL,updated_at=now() WHERE installation_id=$1 AND id=$2")
        .bind(installation).bind(id).execute(&mut *tx).await?.rows_affected();
    if changed == 0 {
        return Err(ScimError::missing());
    }
    audit(&mut tx, "directory.disabled", "directory", id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
