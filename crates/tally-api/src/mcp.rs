//! MCP catalog, inherited authorization and audited operator decisions.
use axum::{Json, extract::State, http::StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use tally_core::valid_mcp_identifier;
use tally_observation_buffer::estate::EstateRecord;
use uuid::Uuid;

use crate::{ApiError, AppState};
pub(crate) type Rules = BTreeMap<String, BTreeMap<String, bool>>;

pub(crate) async fn rules(state: &AppState) -> Result<Rules, ApiError> {
    let installation = state
        .postgres
        .get_or_create_installation_identity()
        .await
        .map_err(ApiError::dependency)?
        .installation_id;
    let rows = sqlx::query_as::<_, (String, String, bool)>(
        "SELECT server_key,tool_name,sanctioned FROM tally_mcp_decisions WHERE installation_id=$1",
    )
    .bind(installation)
    .fetch_all(state.postgres.pool())
    .await
    .map_err(ApiError::dependency)?;
    let mut rules = Rules::new();
    for (server, tool, sanctioned) in rows {
        rules.entry(server).or_default().insert(tool, sanctioned);
    }
    Ok(rules)
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct McpDecision {
    pub server_key: String,
    pub server_name: String,
    pub tool_name: Option<String>,
    pub sanctioned: Option<bool>,
    pub server_sanctioned: Option<bool>,
    pub tool_override: Option<bool>,
    pub decision_source: String,
}
pub(crate) fn decision(rules: &Rules, key: &str, name: &str, tool: Option<&str>) -> McpDecision {
    let server = rules.get(key);
    let parent = server.and_then(|r| r.get("")).copied();
    let override_value = tool
        .and_then(|tool| server.and_then(|r| r.get(tool)))
        .copied();
    McpDecision {
        server_key: key.into(),
        server_name: name.into(),
        tool_name: tool.map(str::to_owned),
        sanctioned: override_value.or(parent),
        server_sanctioned: parent,
        tool_override: override_value,
        decision_source: if override_value.is_some() {
            "tool_override"
        } else if parent.is_some() {
            "server"
        } else {
            "authorization_queue"
        }
        .into(),
    }
}

/// Embedded hosts may have different inheritance rules and operation-level decisions.
pub(crate) enum ObservationPolicy {
    Standalone(Rules),
    Host(tally_store_postgres::mcp_policy::HostMcpPolicy),
}

impl ObservationPolicy {
    pub(crate) async fn load(state: &AppState) -> Result<Self, ApiError> {
        if let Some(policy) = state.postgres.host_mcp_policy() {
            return Ok(Self::Host(policy.await.map_err(ApiError::dependency)?));
        }
        Ok(Self::Standalone(rules(state).await?))
    }

    pub(crate) fn effective(&self) -> &Rules {
        match self {
            Self::Standalone(rules) => rules,
            Self::Host(policy) => &policy.effective,
        }
    }

    pub(crate) fn decision(&self, key: &str, name: &str, tool: Option<&str>) -> McpDecision {
        let mut result = decision(self.effective(), key, name, tool);
        if let Self::Host(policy) = self
            && let Some(tool) = tool
        {
            result.sanctioned = policy
                .effective
                .get(key)
                .and_then(|rules| rules.get(tool))
                .copied()
                .or(result.server_sanctioned.filter(|allowed| !allowed));
            result.tool_override = policy
                .tool_overrides
                .get(key)
                .and_then(|rules| rules.get(tool))
                .copied();
            result.decision_source = if result.sanctioned.is_none() {
                "authorization_queue"
            } else {
                "host_registry"
            }
            .into();
        }
        result
    }
}

async fn inventory(state: &AppState) -> Result<(Vec<EstateRecord>, bool), ApiError> {
    // The AI inventory already holds the whole estate; scanning it again per request is slow.
    crate::ai_inventory::cached_records(state, |record| {
        record.record_type == "node" && record.detail.mcp_server_key.is_some()
    })
    .await
}

#[utoipa::path(get, path="/api/v1/tally/registry/mcp", responses((status=200,body=serde_json::Value)))]
pub(crate) async fn registry(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let policies = rules(&state).await?;
    let (records, truncated) = inventory(&state).await?;
    let mut servers = BTreeMap::new();
    for entry in &tally_connectors::mcp::catalog().entries {
        servers.insert(entry.id.clone(), serde_json::json!({"server_key":entry.id,"name":entry.name,"catalog":entry,"observed":false,"last_seen":null,"evidence":[],"tools":[],"decision":decision(&policies,&entry.id,&entry.name,None)}));
    }
    for record in records.iter().filter(|r| r.detail.kind == "mcp_server") {
        let key = record.detail.mcp_server_key.as_deref().unwrap_or_default();
        let server = servers.entry(key.into()).or_insert_with(|| serde_json::json!({"server_key":key,"name":record.detail.name,"catalog":null,"tools":[],"decision":decision(&policies,key,&record.detail.name,None)}));
        server["observed"] = serde_json::json!(true);
        server["last_seen"] = serde_json::json!(record.last_seen);
        server["evidence"] = serde_json::json!([record.detail.mcp_evidence]);
    }
    for record in records.iter().filter(|r| r.detail.kind == "mcp_tool") {
        let key = record.detail.mcp_server_key.as_deref().unwrap_or_default();
        if let Some(server) = servers.get_mut(key) {
            let tool = record
                .detail
                .mcp_tool_name
                .as_deref()
                .unwrap_or(&record.detail.name);
            let name = server["name"].as_str().unwrap_or_default().to_owned();
            server["tools"].as_array_mut().expect("tools array").push(serde_json::json!({"name":tool,"last_seen":record.last_seen,"evidence":record.detail.mcp_evidence,"decision":decision(&policies,key,&name,Some(tool))}));
        }
    }
    // Explicit overrides remain inspectable even if their event/inventory evidence was deleted.
    for (key, rule) in &policies {
        let server = servers.entry(key.clone()).or_insert_with(|| serde_json::json!({"server_key":key,"name":"Previously observed MCP server","catalog":null,"observed":false,"last_seen":null,"evidence":[],"tools":[],"decision":decision(&policies,key,"Previously observed MCP server",None)}));
        let name = server["name"].as_str().unwrap_or_default().to_owned();
        for tool in rule.keys().filter(|tool| !tool.is_empty()) {
            if !server["tools"]
                .as_array()
                .expect("tools array")
                .iter()
                .any(|item| item["name"] == *tool)
            {
                server["tools"].as_array_mut().expect("tools array").push(serde_json::json!({"name":tool,"last_seen":null,"evidence":null,"decision":decision(&policies,key,&name,Some(tool))}));
            }
        }
    }
    let catalog = tally_connectors::mcp::catalog();
    Ok(Json(
        serde_json::json!({"items":servers.into_values().collect::<Vec<_>>(),"truncated":truncated,"catalog_version":catalog.version,"source_url":catalog.source_url,"source_sha256":catalog.source_sha256,"popularity_basis":catalog.popularity_basis,"content_retained":false}),
    ))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct McpDecisionRequest {
    pub server_keys: Vec<String>,
    pub tool_name: Option<String>,
    /// null clears a decision. A tool then inherits its server's decision.
    pub sanctioned: Option<bool>,
}

#[utoipa::path(post, path="/api/v1/tally/registry/mcp/sanctions", request_body=McpDecisionRequest, responses((status=200,body=serde_json::Value),(status=422,body=crate::ProblemDetails)))]
pub(crate) async fn update(
    State(state): State<AppState>,
    Json(request): Json<McpDecisionRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if request.server_keys.is_empty()
        || request.server_keys.len() > 100
        || request.server_keys.iter().any(|key| {
            key.is_empty()
                || key.len() > 256
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
        || request
            .tool_name
            .as_deref()
            .is_some_and(|tool| !valid_mcp_identifier(tool))
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_mcp_decision",
        ));
    }
    let keys: BTreeSet<_> = request.server_keys.into_iter().collect();
    let (records, _) = inventory(&state).await?;
    let existing = rules(&state).await?;
    for key in &keys {
        let known = tally_connectors::mcp::catalog()
            .entries
            .iter()
            .any(|entry| &entry.id == key)
            || records
                .iter()
                .any(|record| record.detail.mcp_server_key.as_ref() == Some(key))
            || existing.contains_key(key);
        let tool_known = request.tool_name.as_ref().is_none_or(|tool| {
            records.iter().any(|record| {
                record.detail.mcp_server_key.as_ref() == Some(key)
                    && record.detail.mcp_tool_name.as_ref() == Some(tool)
            }) || existing
                .get(key)
                .is_some_and(|rules| rules.contains_key(tool))
        });
        if !known || !tool_known {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "mcp_entity_not_discovered",
            ));
        }
    }
    let installation = state
        .postgres
        .get_or_create_installation_identity()
        .await
        .map_err(ApiError::dependency)?
        .installation_id;
    let mut transaction = state
        .postgres
        .pool()
        .begin()
        .await
        .map_err(ApiError::dependency)?;
    for key in &keys {
        let tool = request.tool_name.as_deref().unwrap_or("");
        if let Some(sanctioned) = request.sanctioned {
            sqlx::query("INSERT INTO tally_mcp_decisions (installation_id,server_key,tool_name,sanctioned) VALUES ($1,$2,$3,$4) ON CONFLICT (installation_id,server_key,tool_name) DO UPDATE SET sanctioned=$4,updated_at=now()")
                .bind(installation).bind(key).bind(tool).bind(sanctioned).execute(&mut *transaction).await.map_err(ApiError::dependency)?;
        } else {
            sqlx::query("DELETE FROM tally_mcp_decisions WHERE installation_id=$1 AND server_key=$2 AND tool_name=$3").bind(installation).bind(key).bind(tool).execute(&mut *transaction).await.map_err(ApiError::dependency)?;
        }
        sqlx::query("INSERT INTO audit_log (audit_id,actor,action,entity_type,entity_id,detail) VALUES ($1,$2,'mcp.sanction_decision','mcp_server',$3,$4)")
            .bind(Uuid::now_v7()).bind(tally_store_postgres::audit_actor()).bind(key).bind(serde_json::json!({"installation_id":installation,"tool_name":request.tool_name,"sanctioned":request.sanctioned,"content_retained":false})).execute(&mut *transaction).await.map_err(ApiError::dependency)?;
    }
    transaction.commit().await.map_err(ApiError::dependency)?;
    crate::ai_inventory::invalidate();
    Ok(Json(
        serde_json::json!({"affected":keys.len(),"saved":true}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tally_connectors::{
        Cursor, PseudonymizationKey, VendorImportConfig,
        mcp::{McpSource, import_mcp_json},
    };

    #[test]
    fn tool_override_wins_and_clear_falls_back_to_server() {
        let policies = Rules::from([(
            "mcp.fixture".into(),
            BTreeMap::from([(String::new(), false), ("read".into(), true)]),
        )]);
        assert_eq!(
            decision(&policies, "mcp.fixture", "Fixture", Some("read")).sanctioned,
            Some(true)
        );
        assert_eq!(
            decision(&policies, "mcp.fixture", "Fixture", Some("write")).sanctioned,
            Some(false)
        );
        assert_eq!(
            decision(&Rules::new(), "mcp.fixture", "Fixture", Some("read")).sanctioned,
            None
        );
        assert!(serde_json::from_value::<McpDecisionRequest>(serde_json::json!({"server_keys":["mcp.fixture"],"sanctioned":true,"installation_id":Uuid::nil()})).is_err());
    }

    async fn set(state: &AppState, tool: Option<&str>, value: Option<bool>) {
        use tower::ServiceExt;
        let response = crate::router(state.clone())
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/v1/tally/registry/mcp/sanctions")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        serde_json::json!({
                            "server_keys":["mcp.context7"], "tool_name":tool, "sanctioned":value
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    async fn count(state: &AppState, status: &str) -> u64 {
        let query = serde_json::from_value(serde_json::json!({"status":status})).unwrap();
        let response =
            crate::event_stream::event_stream(State(state.clone()), axum::extract::Query(query))
                .await
                .unwrap();
        serde_json::to_value(response.0).unwrap()["total"]
            .as_u64()
            .unwrap()
    }

    #[tokio::test]
    #[ignore = "requires an empty disposable TALLY_DISPOSABLE_POSTGRES_URL"]
    #[allow(clippy::too_many_lines)] // One persisted governance, audit and deletion lifecycle.
    async fn mcp_governance_persists_inherits_filters_and_audits() {
        let store = Arc::new(
            tally_store_postgres::PostgresStore::connect(
                &std::env::var("TALLY_DISPOSABLE_POSTGRES_URL").unwrap(),
            )
            .await
            .unwrap(),
        );
        store.migrate().await.unwrap();
        let state =
            crate::state_from_store(store.clone(), crate::SecretCipher::from_bytes([7; 32]))
                .await
                .unwrap();
        let installation = store
            .get_or_create_installation_identity()
            .await
            .unwrap()
            .installation_id;
        let config = VendorImportConfig {
            installation_id: installation,
            connector_instance_id: Uuid::from_u128(701),
            implementation_version: "test".into(),
            source_lineage_id: Some("test-mcp".into()),
            received_at: chrono::Utc::now(),
            checkpoint: Cursor("mcp-test".into()),
            pseudonymization_key: PseudonymizationKey::new(&[7; 32]).unwrap(),
        };
        let imported = import_mcp_json(
            include_bytes!("../../../testing/fixtures/mcp/cloudflare.ndjson"),
            McpSource::Cloudflare,
            &config,
        )
        .unwrap();
        crate::estate::append_ai(
            &state,
            &imported.batch.observations,
            &imported.batch.receipt.canonical_digest,
        )
        .await
        .unwrap();
        let tool = "resolve-library-id";
        assert_eq!(count(&state, "authorization_queue").await, 1);
        set(&state, None, Some(true)).await;
        assert_eq!(count(&state, "sanctioned").await, 1);
        assert_eq!(count(&state, "authorization_queue").await, 0);
        set(&state, Some(tool), Some(false)).await;
        assert_eq!(count(&state, "unsanctioned").await, 1);
        set(&state, Some(tool), None).await;
        assert_eq!(count(&state, "sanctioned").await, 1);
        set(&state, None, Some(false)).await;
        set(&state, Some(tool), Some(true)).await;
        let foreign = Uuid::now_v7();
        sqlx::query("INSERT INTO installations(installation_id,name) VALUES($1,'Foreign test installation')").bind(foreign).execute(store.pool()).await.unwrap();
        sqlx::query("INSERT INTO tally_mcp_decisions(installation_id,server_key,tool_name,sanctioned) VALUES($1,'mcp.context7','resolve-library-id',false)").bind(foreign).execute(store.pool()).await.unwrap();
        assert_eq!(count(&state, "sanctioned").await, 1);
        let restarted =
            crate::state_from_store(store.clone(), crate::SecretCipher::from_bytes([7; 32]))
                .await
                .unwrap();
        assert_eq!(
            decision(
                &rules(&restarted).await.unwrap(),
                "mcp.context7",
                "Context7",
                Some(tool)
            )
            .sanctioned,
            Some(true)
        );
        let registry = registry(State(state.clone())).await.unwrap().0;
        let server = registry["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|server| server["server_key"] == "mcp.context7")
            .unwrap();
        assert_eq!(server["observed"], true);
        assert_eq!(
            server["tools"][0]["decision"]["decision_source"],
            "tool_override"
        );
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE action='mcp.sanction_decision'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(audit_count, 5);
        assert_eq!(store.data_inventory().await.unwrap().registry_sanctions, 2);
        let bad = update(
            State(state.clone()),
            Json(McpDecisionRequest {
                server_keys: vec!["undiscovered".into()],
                tool_name: None,
                sanctioned: Some(true),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
        store
            .delete_data(&["registry_sanctions".into()], None)
            .await
            .unwrap();
        assert!(rules(&state).await.unwrap().is_empty());
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM tally_mcp_decisions WHERE installation_id=$1"
            )
            .bind(foreign)
            .fetch_one(store.pool())
            .await
            .unwrap(),
            1
        );
        assert_eq!(count(&state, "authorization_queue").await, 1);
    }
}
