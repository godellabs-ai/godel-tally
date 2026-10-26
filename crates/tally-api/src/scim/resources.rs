use super::{
    AppState, BASE, Directory, ListParams, ScimError, audit, documents, eq_filter, list_response,
};
use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

async fn resource(
    db: &mut PgConnection,
    d: &Directory,
    kind: &str,
    id: Uuid,
) -> Result<Value, ScimError> {
    let row=sqlx::query("SELECT document,created_at,updated_at FROM tally_directory_resources WHERE installation_id=$1 AND connection_id=$2 AND kind=$3 AND id=$4 AND deleted_at IS NULL")
        .bind(d.installation).bind(d.id).bind(kind).bind(id).fetch_optional(&mut *db).await?.ok_or_else(ScimError::missing)?;
    let mut value: Value = row.get("document");
    value["id"] = json!(id);
    value["meta"] = json!({"resourceType":kind,"created":row.get::<DateTime<Utc>,_>("created_at"),"lastModified":row.get::<DateTime<Utc>,_>("updated_at"),"location":format!("{BASE}/{kind}s/{id}")});
    if kind == "Group" {
        let members:Vec<(Uuid,String)>=sqlx::query_as("SELECT u.id,COALESCE(u.document->>'displayName',u.name) FROM tally_directory_memberships m JOIN tally_directory_resources u ON u.installation_id=m.installation_id AND u.connection_id=m.connection_id AND u.id=m.user_id WHERE m.installation_id=$1 AND m.connection_id=$2 AND m.group_id=$3 AND u.deleted_at IS NULL ORDER BY u.id")
            .bind(d.installation).bind(d.id).bind(id).fetch_all(&mut *db).await?;
        value["members"]=json!(members.into_iter().map(|(id,name)|json!({"value":id,"display":name,"type":"User","$ref":format!("{BASE}/Users/{id}")})).collect::<Vec<_>>());
    } else {
        let groups:Vec<(Uuid,String)>=sqlx::query_as("SELECT g.id,g.name FROM tally_directory_memberships m JOIN tally_directory_resources g ON g.installation_id=m.installation_id AND g.connection_id=m.connection_id AND g.id=m.group_id WHERE m.installation_id=$1 AND m.connection_id=$2 AND m.user_id=$3 AND g.deleted_at IS NULL ORDER BY g.id")
            .bind(d.installation).bind(d.id).bind(id).fetch_all(&mut *db).await?;
        value["groups"]=json!(groups.into_iter().map(|(id,name)|json!({"value":id,"display":name,"type":"direct","$ref":format!("{BASE}/Groups/{id}")})).collect::<Vec<_>>());
    }
    Ok(value)
}
async fn list(
    state: AppState,
    d: Directory,
    kind: &str,
    params: ListParams,
) -> Result<Json<Value>, ScimError> {
    let start = params.start_index.unwrap_or(1).max(1);
    let count = params.count.unwrap_or(100).clamp(0, 200);
    let mut column = "name";
    let mut exact = false;
    let filter = if let Some(filter) = params.filter {
        let (attribute, value) = eq_filter(&filter)?;
        match attribute.as_str() {
            "externalid" => {
                column = "external_id";
                exact = true;
            }
            "id" => {
                column = "id::text";
                exact = true;
            }
            "username" if kind == "User" => {}
            "displayname" if kind == "Group" => {}
            _ => {
                return Err(ScimError::new(
                    StatusCode::BAD_REQUEST,
                    "invalidFilter",
                    "Unsupported filter attribute",
                ));
            }
        }
        Some(value)
    } else {
        None
    };
    let comparison = if exact {
        format!("{column}=$4")
    } else {
        format!("lower({column})=lower($4)")
    };
    let predicate = format!(
        "installation_id=$1 AND connection_id=$2 AND kind=$3 AND deleted_at IS NULL AND ($4::text IS NULL OR {comparison})"
    );
    let mut tx = state.postgres.pool().begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM tally_directory_resources WHERE {predicate}"
    )))
    .bind(d.installation)
    .bind(d.id)
    .bind(kind)
    .bind(&filter)
    .fetch_one(&mut *tx)
    .await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT id FROM tally_directory_resources WHERE {predicate} ORDER BY id LIMIT $5 OFFSET $6"
    )))
    .bind(d.installation)
    .bind(d.id)
    .bind(kind)
    .bind(filter)
    .bind(count)
    .bind(start - 1)
    .fetch_all(&mut *tx)
    .await?;
    let mut values = Vec::new();
    for id in ids {
        values.push(resource(&mut tx, &d, kind, id).await?);
    }
    tx.commit().await?;
    Ok(Json(list_response(values, total, start)))
}
async fn lock(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    d: &Directory,
) -> Result<(), ScimError> {
    let enabled:Option<bool>=sqlx::query_scalar("SELECT enabled FROM tally_directory_connections WHERE installation_id=$1 AND id=$2 FOR UPDATE").bind(d.installation).bind(d.id).fetch_optional(&mut **tx).await?;
    if enabled != Some(true) {
        return Err(ScimError::new(
            StatusCode::UNAUTHORIZED,
            "",
            "Directory is disabled",
        ));
    }
    Ok(())
}
async fn save(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    d: &Directory,
    kind: &str,
    id: Uuid,
    body: &Value,
    create: bool,
) -> Result<(), ScimError> {
    let mut members = Vec::new();
    if kind == "Group" {
        for member in body["members"].as_array().into_iter().flatten() {
            members.push(
                Uuid::parse_str(member["value"].as_str().unwrap_or(""))
                    .map_err(|_| ScimError::bad("Invalid member id"))?,
            );
        }
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM tally_directory_resources WHERE installation_id=$1 AND connection_id=$2 AND kind='User' AND id=ANY($3) AND deleted_at IS NULL").bind(d.installation).bind(d.id).bind(&members).fetch_one(&mut **tx).await?;
        if usize::try_from(count).ok() != Some(members.len()) {
            return Err(ScimError::bad(
                "Group members must be users in this directory",
            ));
        }
    }
    let name = body[if kind == "User" {
        "userName"
    } else {
        "displayName"
    }]
    .as_str()
    .ok_or_else(|| ScimError::bad("Resource name is required"))?;
    let external = body["externalId"].as_str();
    if create {
        sqlx::query("INSERT INTO tally_directory_resources(installation_id,connection_id,id,kind,name,external_id,document) VALUES($1,$2,$3,$4,$5,$6,$7)").bind(d.installation).bind(d.id).bind(id).bind(kind).bind(name).bind(external).bind(body).execute(&mut **tx).await?;
    } else {
        sqlx::query("UPDATE tally_directory_resources SET name=$4,external_id=$5,document=$6,updated_at=now() WHERE installation_id=$1 AND connection_id=$2 AND id=$3 AND deleted_at IS NULL").bind(d.installation).bind(d.id).bind(id).bind(name).bind(external).bind(body).execute(&mut **tx).await?;
    }
    if kind == "Group" {
        sqlx::query("DELETE FROM tally_directory_memberships WHERE installation_id=$1 AND connection_id=$2 AND group_id=$3").bind(d.installation).bind(d.id).bind(id).execute(&mut **tx).await?;
        for user in members {
            sqlx::query("INSERT INTO tally_directory_memberships(installation_id,connection_id,group_id,user_id) VALUES($1,$2,$3,$4)").bind(d.installation).bind(d.id).bind(id).bind(user).execute(&mut **tx).await?;
        }
    } else {
        sqlx::query("DELETE FROM tally_directory_user_aliases WHERE installation_id=$1 AND connection_id=$2 AND user_id=$3").bind(d.installation).bind(d.id).bind(id).execute(&mut **tx).await?;
        if body["active"] == true {
            let mut aliases = std::collections::BTreeSet::new();
            aliases.insert(name.trim().to_lowercase());
            for email in body["emails"].as_array().into_iter().flatten() {
                if let Some(value) = email["value"].as_str() {
                    aliases.insert(value.trim().to_lowercase());
                }
            }
            for alias in aliases
                .into_iter()
                .filter(|s| s.contains('@') && !s.chars().any(char::is_whitespace))
            {
                sqlx::query("INSERT INTO tally_directory_user_aliases(installation_id,connection_id,user_id,alias) VALUES($1,$2,$3,$4)").bind(d.installation).bind(d.id).bind(id).bind(alias).execute(&mut **tx).await?;
            }
        }
    }
    audit(
        tx,
        if create {
            "directory.resource_created"
        } else {
            "directory.resource_updated"
        },
        kind,
        id,
    )
    .await?;
    Ok(())
}
type ResourceResponse = (StatusCode, HeaderMap, Json<Value>);
fn response(status: StatusCode, value: Value) -> Result<ResourceResponse, ScimError> {
    let mut headers = HeaderMap::new();
    if let Some(location) = value["meta"]["location"].as_str() {
        headers.insert(
            header::LOCATION,
            HeaderValue::from_str(location).map_err(ScimError::internal)?,
        );
    }
    Ok((status, headers, Json(value)))
}
async fn write(
    state: AppState,
    d: Directory,
    kind: &str,
    id: Option<Uuid>,
    body: Value,
    patch: bool,
) -> Result<ResourceResponse, ScimError> {
    let mut tx = state.postgres.pool().begin().await?;
    lock(&mut tx, &d).await?;
    let current = if let Some(id) = id {
        Some(resource(&mut tx, &d, kind, id).await?)
    } else {
        None
    };
    let body = if patch {
        documents::patch(
            current.as_ref().ok_or_else(ScimError::missing)?,
            &body,
            kind,
        )?
    } else {
        documents::normalize(&body, kind)?
    };
    let create = id.is_none();
    let id = id.unwrap_or_else(Uuid::now_v7);
    save(&mut tx, &d, kind, id, &body, create).await?;
    let value = resource(&mut tx, &d, kind, id).await?;
    tx.commit().await?;
    response(
        if create {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        value,
    )
}
async fn remove(
    state: AppState,
    d: Directory,
    kind: &str,
    id: Uuid,
) -> Result<StatusCode, ScimError> {
    let mut tx = state.postgres.pool().begin().await?;
    lock(&mut tx, &d).await?;
    let changed=sqlx::query("UPDATE tally_directory_resources SET deleted_at=now(),updated_at=now() WHERE installation_id=$1 AND connection_id=$2 AND kind=$3 AND id=$4 AND deleted_at IS NULL").bind(d.installation).bind(d.id).bind(kind).bind(id).execute(&mut *tx).await?.rows_affected();
    if changed == 0 {
        return Err(ScimError::missing());
    }
    sqlx::query("DELETE FROM tally_directory_user_aliases WHERE installation_id=$1 AND connection_id=$2 AND user_id=$3").bind(d.installation).bind(d.id).bind(id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM tally_directory_memberships WHERE installation_id=$1 AND connection_id=$2 AND (user_id=$3 OR group_id=$3)").bind(d.installation).bind(d.id).bind(id).execute(&mut *tx).await?;
    audit(&mut tx, "directory.resource_deleted", kind, id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
fn parse_id(id: &str) -> Result<Uuid, ScimError> {
    Uuid::parse_str(id).map_err(|_| ScimError::missing())
}
fn parse_body(body: Result<Json<Value>, JsonRejection>) -> Result<Value, ScimError> {
    body.map(|Json(v)| v)
        .map_err(|e| ScimError::new(e.status(), "invalidSyntax", "Invalid SCIM JSON body"))
}
macro_rules! handlers {
    ($kind:literal,$collection:literal,$item:literal,$list:ident,$get:ident,$create:ident,$replace:ident,$patch:ident,$delete:ident) => {
        #[utoipa::path(get,path=$collection,tag="Standalone SCIM provisioning",params(("filter"=Option<String>,Query),("startIndex"=Option<i64>,Query),("count"=Option<i64>,Query)),responses((status=200,body=Value,content_type="application/scim+json"),(status=401,description="SCIM bearer token required")),security(("scimBearer"=[])))]
        pub(super) async fn $list(
            State(state): State<AppState>,
            Extension(d): Extension<Directory>,
            params: Result<Query<ListParams>, QueryRejection>,
        ) -> Result<Json<Value>, ScimError> {
            list(
                state,
                d,
                $kind,
                params
                    .map_err(|_| ScimError::bad("Invalid pagination or filter query"))?
                    .0,
            )
            .await
        }
        #[utoipa::path(get,path=$item,tag="Standalone SCIM provisioning",params(("id"=String,Path)),responses((status=200,body=Value,content_type="application/scim+json"),(status=401,description="SCIM bearer token required")),security(("scimBearer"=[])))]
        pub(super) async fn $get(
            State(state): State<AppState>,
            Extension(d): Extension<Directory>,
            Path(id): Path<String>,
        ) -> Result<Json<Value>, ScimError> {
            let mut db = state.postgres.pool().acquire().await?;
            Ok(Json(resource(&mut db, &d, $kind, parse_id(&id)?).await?))
        }
        #[utoipa::path(post,path=$collection,tag="Standalone SCIM provisioning",request_body(content=Value,content_type="application/scim+json"),responses((status=201,body=Value,content_type="application/scim+json"),(status=401,description="SCIM bearer token required")),security(("scimBearer"=[])))]
        pub(super) async fn $create(
            State(state): State<AppState>,
            Extension(d): Extension<Directory>,
            body: Result<Json<Value>, JsonRejection>,
        ) -> Result<ResourceResponse, ScimError> {
            write(state, d, $kind, None, parse_body(body)?, false).await
        }
        #[utoipa::path(put,path=$item,tag="Standalone SCIM provisioning",params(("id"=String,Path)),request_body(content=Value,content_type="application/scim+json"),responses((status=200,body=Value,content_type="application/scim+json"),(status=401,description="SCIM bearer token required")),security(("scimBearer"=[])))]
        pub(super) async fn $replace(
            State(state): State<AppState>,
            Extension(d): Extension<Directory>,
            Path(id): Path<String>,
            body: Result<Json<Value>, JsonRejection>,
        ) -> Result<ResourceResponse, ScimError> {
            write(
                state,
                d,
                $kind,
                Some(parse_id(&id)?),
                parse_body(body)?,
                false,
            )
            .await
        }
        #[utoipa::path(patch,path=$item,tag="Standalone SCIM provisioning",params(("id"=String,Path)),request_body(content=Value,content_type="application/scim+json"),responses((status=200,body=Value,content_type="application/scim+json"),(status=401,description="SCIM bearer token required")),security(("scimBearer"=[])))]
        pub(super) async fn $patch(
            State(state): State<AppState>,
            Extension(d): Extension<Directory>,
            Path(id): Path<String>,
            body: Result<Json<Value>, JsonRejection>,
        ) -> Result<ResourceResponse, ScimError> {
            write(
                state,
                d,
                $kind,
                Some(parse_id(&id)?),
                parse_body(body)?,
                true,
            )
            .await
        }
        #[utoipa::path(delete,path=$item,tag="Standalone SCIM provisioning",params(("id"=String,Path)),responses((status=204,description="Deleted"),(status=401,description="SCIM bearer token required")),security(("scimBearer"=[])))]
        pub(super) async fn $delete(
            State(state): State<AppState>,
            Extension(d): Extension<Directory>,
            Path(id): Path<String>,
        ) -> Result<StatusCode, ScimError> {
            remove(state, d, $kind, parse_id(&id)?).await
        }
    };
}
handlers!(
    "User",
    "/api/v1/tally/scim/v2/Users",
    "/api/v1/tally/scim/v2/Users/{id}",
    list_users,
    get_user,
    create_user,
    replace_user,
    patch_user,
    delete_user
);
handlers!(
    "Group",
    "/api/v1/tally/scim/v2/Groups",
    "/api/v1/tally/scim/v2/Groups/{id}",
    list_groups,
    get_group,
    create_group,
    replace_group,
    patch_group,
    delete_group
);
