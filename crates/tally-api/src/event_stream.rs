use super::{ApiError, AppState, ProblemDetails};
use axum::{Json, extract::Query, http::StatusCode};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tally_core::{Observation, ObservationKind};
use tally_observation_buffer::event_stream::{EventAuthorizationFilter, EventStreamFilter};
use tally_store_postgres::{EventFindingContext, GovernanceFindingStatus};
use utoipa::{IntoParams, ToSchema};

#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(super) struct StreamQuery {
    /// Current provider/model authorization: `all`, `unsanctioned`, `authorization_queue`, or `sanctioned`.
    status: Option<String>,
    /// One-based page number. Out-of-range pages clamp to the last page.
    page: Option<u64>,
    /// Rows per page, 1 through 500; defaults to 100.
    page_size: Option<u16>,
    /// Inclusive observation time lower bound, Unix milliseconds.
    from: Option<i64>,
    /// Inclusive observation time upper bound, Unix milliseconds.
    until: Option<i64>,
    /// Reuse the returned receipt-time cutoff while paging. Refresh to obtain a new cutoff.
    snapshot: Option<i64>,
    /// Case-insensitive literal search across retained event metadata and event/source IDs.
    q: Option<String>,
    /// Exact observation kind (`snake_case`).
    kind: Option<String>,
    connector_id: Option<uuid::Uuid>,
    /// Case-insensitive literal match against source action, result, or response code.
    outcome: Option<String>,
    /// newest (default) or oldest, with observation ID as a deterministic tie breaker.
    sort: Option<String>,
    /// Include event-time device correlation and related-user evidence for the agent map.
    /// Opt-in and limited to 200 events per page; ordinary table reads remain inexpensive.
    #[serde(default)]
    include_identity: bool,
}

impl StreamQuery {
    fn authorization_status(&self) -> Result<Option<GovernanceFindingStatus>, ApiError> {
        match self.status.as_deref().unwrap_or("all") {
            "all" => Ok(None),
            "unsanctioned" => Ok(Some(GovernanceFindingStatus::Unsanctioned)),
            "authorization_queue" => Ok(Some(GovernanceFindingStatus::AuthorizationQueue)),
            "sanctioned" => Ok(Some(GovernanceFindingStatus::Sanctioned)),
            _ => Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_event_stream_query",
            )),
        }
    }
    fn filter(&self, installation_id: uuid::Uuid, now: i64) -> Result<EventStreamFilter, ApiError> {
        self.authorization_status()?;
        let invalid = || ApiError::new(StatusCode::BAD_REQUEST, "invalid_event_stream_query");
        let snapshot = self.snapshot.unwrap_or(now).min(now);
        let from = self.from.unwrap_or(0);
        let until = self.until.unwrap_or(snapshot);
        if from < 0
            || until < from
            || snapshot < 0
            || self.page == Some(0)
            || (self.include_identity && self.page_size.unwrap_or(100) > 200)
            || self
                .page_size
                .is_some_and(|size| !(1..=500).contains(&size))
            || self
                .sort
                .as_deref()
                .is_some_and(|sort| !["newest", "oldest"].contains(&sort))
        {
            return Err(invalid());
        }
        let text = |value: &Option<String>| -> Result<String, ApiError> {
            let value = value.as_deref().unwrap_or("").trim();
            if value.len() > 256 || value.chars().any(char::is_control) {
                return Err(invalid());
            }
            Ok(value.to_owned())
        };
        let kind = text(&self.kind)?;
        if !kind.is_empty()
            && serde_json::from_value::<ObservationKind>(serde_json::json!(kind)).is_err()
        {
            return Err(invalid());
        }
        Ok(EventStreamFilter {
            installation_id,
            from,
            until,
            snapshot,
            query: text(&self.q)?,
            kind,
            connector_id: self.connector_id,
            outcome: text(&self.outcome)?,
            oldest_first: self.sort.as_deref() == Some("oldest"),
            authorization: None,
        })
    }
}

#[derive(Serialize, ToSchema)]
pub(super) struct StreamSource {
    connector_id: uuid::Uuid,
    label: String,
}

#[derive(Serialize, ToSchema)]
pub(super) struct StreamResponse {
    items: Vec<Observation>,
    total: u64,
    page: u64,
    page_size: u16,
    total_pages: u64,
    snapshot: i64,
    sources: Vec<StreamSource>,
    /// Current registry context linked to the exact events on this page.
    findings: Vec<EventFindingContext>,
    mcp_decisions: std::collections::BTreeMap<uuid::Uuid, crate::mcp::McpDecision>,
    saas_inventory_states: std::collections::BTreeMap<
        uuid::Uuid,
        tally_store_postgres::saas_inventory::SaasInventoryContext,
    >,
    oauth_states: std::collections::BTreeMap<uuid::Uuid, tally_store_postgres::oauth::OAuthContext>,
    software_states:
        std::collections::BTreeMap<uuid::Uuid, tally_store_postgres::software::SoftwareContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identities: Option<std::collections::BTreeMap<uuid::Uuid, serde_json::Value>>,
}

#[utoipa::path(get, path = "/api/v1/tally/event-stream", params(StreamQuery), responses(
    (status = 200, body = StreamResponse), (status = 400, body = ProblemDetails)
))]
#[allow(clippy::too_many_lines)] // Keep exact paging and the shared authorization snapshot together.
pub(super) async fn event_stream(
    axum::extract::State(state): axum::extract::State<AppState>,
    Query(query): Query<StreamQuery>,
) -> Result<Json<StreamResponse>, ApiError> {
    let identity = state
        .postgres
        .get_or_create_installation_identity()
        .await
        .map_err(ApiError::dependency)?;
    let mut filter = query.filter(identity.installation_id, Utc::now().timestamp_millis())?;
    let mcp_rules = crate::mcp::ObservationPolicy::load(&state).await?;
    if let Some(status) = query.authorization_status()? {
        filter.authorization = Some(EventAuthorizationFilter {
            observation_ids: state
                .postgres
                .event_authorization_ids(identity.installation_id, status)
                .await
                .map_err(ApiError::dependency)?
                .into_iter()
                .collect(),
            exclude: status == GovernanceFindingStatus::AuthorizationQueue,
            mcp_rules: mcp_rules.effective().clone(),
            explicit_tool_approval: matches!(mcp_rules, crate::mcp::ObservationPolicy::Host(_)),
            mcp_status: match status {
                GovernanceFindingStatus::Sanctioned => Some(true),
                GovernanceFindingStatus::Unsanctioned => Some(false),
                GovernanceFindingStatus::AuthorizationQueue => None,
            },
        });
    }
    let (page, connectors) = tokio::join!(
        state.observations.event_stream(
            &filter,
            query.page.unwrap_or(1),
            query.page_size.unwrap_or(100)
        ),
        state.postgres.list_connector_labels(),
    );
    let page = page.map_err(ApiError::dependency)?;
    let findings = state
        .postgres
        .event_finding_contexts(
            identity.installation_id,
            &page
                .items
                .iter()
                .map(|item| item.observation_id)
                .collect::<Vec<_>>(),
        )
        .await
        .map_err(ApiError::dependency)?;
    let mut sources = connectors
        .map_err(ApiError::dependency)?
        .into_iter()
        .map(|connector| StreamSource {
            connector_id: connector.connector_instance_id,
            label: if connector.friendly_name.trim().is_empty() {
                connector.display_name
            } else {
                connector.friendly_name
            },
        })
        .collect::<Vec<_>>();
    // Deleted connectors remain selectable on pages containing their immutable events.
    for item in &page.items {
        if !sources
            .iter()
            .any(|source| source.connector_id == item.connector.instance_id)
        {
            sources.push(StreamSource {
                connector_id: item.connector.instance_id,
                label: item.connector.connector_type.clone(),
            });
        }
    }
    sources.sort_by(|a, b| {
        a.label
            .cmp(&b.label)
            .then(a.connector_id.cmp(&b.connector_id))
    });
    let identities = if query.include_identity {
        Some(event_identities(&state, identity.installation_id, &page.items).await?)
    } else {
        None
    };
    let as_of = chrono::DateTime::from_timestamp_millis(filter.snapshot)
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_event_stream_query"))?;
    let mut software_states = std::collections::BTreeMap::new();
    for chunk in page.items.chunks(8) {
        let mut tasks = tokio::task::JoinSet::new();
        for event in chunk.iter().filter(|o| o.software.is_some()) {
            let store = state.postgres.clone();
            let event = event.clone();
            tasks.spawn(async move {
                store
                    .software_context(&event, as_of)
                    .await
                    .map(|context| (event.observation_id, context))
            });
        }
        while let Some(result) = tasks.join_next().await {
            let (id, context) = result
                .map_err(ApiError::dependency)?
                .map_err(ApiError::dependency)?;
            software_states.insert(id, context);
        }
    }
    let mut oauth_states = std::collections::BTreeMap::new();
    for chunk in page.items.chunks(8) {
        let mut tasks = tokio::task::JoinSet::new();
        for event in chunk.iter().filter(|o| o.oauth.is_some()) {
            let store = state.postgres.clone();
            let event = event.clone();
            tasks.spawn(async move {
                store
                    .oauth_context(
                        event.installation_id,
                        event.connector.instance_id,
                        event.oauth.as_ref().expect("filtered OAuth event"),
                        as_of,
                    )
                    .await
                    .map(|context| (event.observation_id, context))
            });
        }
        while let Some(result) = tasks.join_next().await {
            let (id, context) = result
                .map_err(ApiError::dependency)?
                .map_err(ApiError::dependency)?;
            oauth_states.insert(id, context);
        }
    }
    let mut saas_inventory_states = std::collections::BTreeMap::new();
    for chunk in page.items.chunks(8) {
        let mut tasks = tokio::task::JoinSet::new();
        for event in chunk.iter().filter(|o| o.saas_inventory.is_some()) {
            let store = state.postgres.clone();
            let event = event.clone();
            tasks.spawn(async move {
                store
                    .saas_inventory_context(
                        event.installation_id,
                        event.connector.instance_id,
                        event
                            .saas_inventory
                            .as_ref()
                            .expect("filtered SaaS inventory event"),
                        as_of,
                    )
                    .await
                    .map(|context| (event.observation_id, context))
            });
        }
        while let Some(result) = tasks.join_next().await {
            let (id, context) = result
                .map_err(ApiError::dependency)?
                .map_err(ApiError::dependency)?;
            saas_inventory_states.insert(id, context);
        }
    }
    Ok(Json(StreamResponse {
        saas_inventory_states,
        oauth_states,
        software_states,
        mcp_decisions: page
            .items
            .iter()
            .filter_map(|observation| {
                observation.mcp.as_ref().map(|mcp| {
                    (
                        observation.observation_id,
                        mcp_rules.decision(
                            &mcp.server_key,
                            &mcp.server_name,
                            mcp.tool_name.as_deref(),
                        ),
                    )
                })
            })
            .collect(),
        items: page.items,
        total: page.total,
        page: page.page,
        page_size: page.page_size,
        total_pages: page.total_pages,
        snapshot: filter.snapshot,
        sources,
        findings,
        identities,
    }))
}

async fn event_identities(
    state: &AppState,
    installation_id: uuid::Uuid,
    items: &[Observation],
) -> Result<std::collections::BTreeMap<uuid::Uuid, serde_json::Value>, ApiError> {
    let mut contexts = std::collections::BTreeMap::new();
    // Bound database concurrency and cancel pending work when the request is dropped.
    for chunk in items.chunks(8) {
        let mut tasks = tokio::task::JoinSet::new();
        for event in chunk {
            let store = state.postgres.clone();
            let activity = tally_core::ActivityAttribution::from(event);
            let (_, user_id, _) = tally_store_postgres::identity::identity_ids(event);
            tasks.spawn(async move {
                let mut context = store
                    .activity_identity_context(installation_id, &activity)
                    .await?;
                context["source_user_id"] = serde_json::json!(user_id);
                Ok::<_, tally_store_postgres::PostgresStoreError>((
                    activity.observation_id,
                    context,
                ))
            });
        }
        while let Some(result) = tasks.join_next().await {
            let (id, context) = result
                .map_err(ApiError::dependency)?
                .map_err(ApiError::dependency)?;
            contexts.insert(id, context);
        }
    }
    Ok(contexts)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "requires TALLY_DISPOSABLE_POSTGRES_URL pointing to a fresh database"]
    #[allow(clippy::too_many_lines)] // One disposable installation exercises the full API contract.
    async fn map_identity_is_opt_in_source_associated_and_installation_scoped() {
        use std::sync::Arc;
        use tally_core::{
            ConnectorRef, DeviceIdentifierKind, DigestAlgorithm, EvidenceReceipt,
            IdentityObservation, IdentityRole,
        };
        let store = Arc::new(
            tally_store_postgres::PostgresStore::connect(
                &std::env::var("TALLY_DISPOSABLE_POSTGRES_URL").unwrap(),
            )
            .await
            .unwrap(),
        );
        store.migrate().await.unwrap();
        let installation = store
            .get_or_create_installation_identity()
            .await
            .unwrap()
            .installation_id;
        let source = uuid::Uuid::new_v4();
        let at = Utc::now() - chrono::Duration::minutes(10);
        let mut inventory = Observation::new(
            installation,
            at,
            ConnectorRef {
                instance_id: source,
                connector_type: "host_identity_v1".into(),
                implementation_version: "test".into(),
                source_lineage_id: None,
            },
            ObservationKind::NetworkMapping,
            EvidenceReceipt::RecordDigest {
                algorithm: DigestAlgorithm::Sha256,
                digest: "ab".repeat(32),
            },
        );
        inventory.actor.device_key = Some("native-device".into());
        inventory.actor.hostname = Some("map-laptop".into());
        inventory.actor.identity = Some(IdentityObservation {
            subject_key: "directory-user".into(),
            email: Some("owner@example.test".into()),
            source_subject: None,
            source_subject_kind: None,
            authority: None,
            directory_key: None,
            application_key: None,
            display_label: None,
        });
        inventory.inventory.device_key_kind = Some(DeviceIdentifierKind::SourceNative);
        inventory.inventory.user_role = Some(IdentityRole::PrimaryUser);
        inventory.inventory.snapshot_at = Some(at);
        inventory.inventory.valid_until = Some(at + chrono::Duration::hours(1));
        store
            .replace_identity_source_snapshot(installation, source, at, &[inventory.clone()])
            .await
            .unwrap();
        let mut event = inventory.clone();
        event.observation_id = uuid::Uuid::new_v4();
        event.observed_at = at + chrono::Duration::minutes(1);
        event.kind = ObservationKind::HttpMetadata;
        event.actor.identity = None;
        event.inventory.snapshot_at = None;
        event.inventory.user_role = None;
        let mut foreign = event.clone();
        foreign.installation_id = uuid::Uuid::new_v4();
        foreign.observation_id = uuid::Uuid::new_v4();
        let state = crate::state_from_store(
            store,
            tally_config::SecretCipher::from_hex(&"11".repeat(32)).unwrap(),
        )
        .await
        .unwrap();
        state
            .observations
            .append_observations(&[event.clone(), foreign], &"ab".repeat(32))
            .await
            .unwrap();
        let Json(ordinary) = event_stream(
            axum::extract::State(state.clone()),
            Query(StreamQuery::default()),
        )
        .await
        .unwrap();
        assert_eq!(ordinary.total, 1);
        assert!(
            serde_json::to_value(ordinary)
                .unwrap()
                .get("identities")
                .is_none()
        );
        let Json(enriched) = event_stream(
            axum::extract::State(state),
            Query(StreamQuery {
                include_identity: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        assert_eq!(enriched.items.len(), 1);
        assert!(enriched.items[0].actor.identity.is_none());
        let contexts = enriched.identities.unwrap();
        assert_eq!(contexts.len(), 1);
        let context = &contexts[&event.observation_id];
        assert_eq!(context["request_actor_inferred"], false);
        assert_eq!(context["source_user_id"], serde_json::Value::Null);
        assert_eq!(
            context["related_users"][0]["identity"]["email"],
            "owner@example.test"
        );
        assert_eq!(context["related_users"][0]["role"], "primary_user");
        assert_eq!(
            context["related_users"][0]["observation_id"],
            inventory.observation_id.to_string()
        );
    }

    #[test]
    fn validates_bounds_and_literal_filters() {
        let id = uuid::Uuid::nil();
        for size in [100, 250, 500] {
            assert!(
                StreamQuery {
                    page_size: Some(size),
                    ..Default::default()
                }
                .filter(id, 123)
                .is_ok()
            );
        }
        let query = StreamQuery {
            q: Some("  O'Reilly \\ %_  ".into()),
            ..Default::default()
        };
        let filter = query.filter(id, 123).unwrap();
        assert_eq!(filter.query, "O'Reilly \\ %_");
        assert_eq!((filter.from, filter.until, filter.snapshot), (0, 123, 123));
        for query in [
            StreamQuery {
                include_identity: true,
                page_size: Some(201),
                ..Default::default()
            },
            StreamQuery {
                status: Some("allowed".into()),
                ..Default::default()
            },
            StreamQuery {
                page: Some(0),
                ..Default::default()
            },
            StreamQuery {
                page_size: Some(501),
                ..Default::default()
            },
            StreamQuery {
                from: Some(200),
                until: Some(100),
                ..Default::default()
            },
            StreamQuery {
                kind: Some("invalid".into()),
                ..Default::default()
            },
            StreamQuery {
                sort: Some("DESC; DROP".into()),
                ..Default::default()
            },
            StreamQuery {
                q: Some("\nsearch".into()),
                outcome: Some("bad\tvalue".into()),
                ..Default::default()
            },
        ] {
            assert!(query.filter(id, 123).is_err());
        }
        assert!(
            StreamQuery::default()
                .authorization_status()
                .unwrap()
                .is_none()
        );
        for status in ["all", "unsanctioned", "authorization_queue", "sanctioned"] {
            assert!(
                StreamQuery {
                    status: Some(status.into()),
                    ..Default::default()
                }
                .filter(id, 123)
                .is_ok()
            );
        }
    }
}
