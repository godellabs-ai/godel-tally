//! Real PostgreSQL paging with Google HTTP contract fixtures; no Google project is contacted.
use super::*;
use axum::{
    Json, Router,
    extract::{OriginalUri, Query},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tally_core::Observation;
const TENANT: &str = "123456789012";
const REGION: &str = "us-central1";
fn runtime(id: usize) -> Value {
    json!({"name":format!("projects/{TENANT}/locations/{REGION}/reasoningEngines/{}",1000+id),"displayName":format!("Vertex runtime {id}"),"updateTime":"2026-10-01T10:00:00.123456Z","description":"PRIVATE_VERTEX_CANARY","spec":{"deploymentSpec":{"env":[{"name":"SECRET","value":"PRIVATE_VERTEX_CANARY"}]}}})
}
pub(super) async fn fixture(mode: &'static str) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let count = Arc::new(AtomicUsize::new(0));
    let router = Router::new().fallback(get(
        move |OriginalUri(uri): OriginalUri,
              Query(query): Query<BTreeMap<String, String>>,
              headers: HeaderMap| {
            let count = Arc::clone(&count);
            async move {
                assert_eq!(headers["authorization"], "Bearer FIXTURE_TOKEN_CANARY");
                assert_eq!(
                    uri.path(),
                    format!("/v1/projects/{TENANT}/locations/{REGION}/reasoningEngines")
                );
                assert_eq!(query["pageSize"], "100");
                assert_eq!(
                    query["fields"],
                    "reasoningEngines(name,displayName,updateTime),nextPageToken"
                );
                let second = query.contains_key("pageToken");
                if second {
                    assert_eq!(query["pageToken"], "second+/=");
                }
                if mode == "throttle" && count.fetch_add(1, Ordering::SeqCst) == 0 {
                    return StatusCode::TOO_MANY_REQUESTS.into_response();
                }
                if mode == "denied" && second {
                    return StatusCode::FORBIDDEN.into_response();
                }
                if mode == "empty-object" {
                    return Json(json!({})).into_response();
                }
                if mode == "missing-array" {
                    return Json(json!({"unrelated":[]})).into_response();
                }
                if mode == "null-array" {
                    return Json(json!({"reasoningEngines":null})).into_response();
                }
                if mode == "error-envelope" {
                    return Json(json!({"error":{"message":"PRIVATE_VERTEX_CANARY"}}))
                        .into_response();
                }
                if mode == "redirect" {
                    return (StatusCode::FOUND, [("location", "http://127.0.0.1:9/")])
                        .into_response();
                }
                let total = if mode == "empty" {
                    0
                } else if mode == "small" {
                    1
                } else {
                    102
                };
                let mut rows: Vec<_> =
                    (if second { 100 } else { 0 }..if second { total } else { total.min(100) })
                        .map(runtime)
                        .collect();
                if mode == "duplicate" && second {
                    rows[0] = runtime(0);
                }
                if mode == "wrong-region" {
                    rows[0]["name"] = json!(format!(
                        "projects/{TENANT}/locations/europe-west1/reasoningEngines/1000"
                    ));
                }
                if mode == "wrong-project" {
                    rows[0]["name"] = json!(format!(
                        "projects/999999999999/locations/{REGION}/reasoningEngines/1000"
                    ));
                }
                if mode == "malformed-date" && second {
                    rows[0]["updateTime"] = json!(0);
                }
                let next = if !second && total > 100 || mode == "token-loop" {
                    "second+/="
                } else {
                    ""
                };
                let mut response = json!({"reasoningEngines":rows,"nextPageToken":next});
                if mode == "bad-token" {
                    response["nextPageToken"] = json!(42);
                }
                Json(response).into_response()
            }
        },
    ));
    (
        origin,
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        }),
    )
}
fn leased(config: &VendorImportConfig, refs: &Value) -> LeasedConnectorJob {
    LeasedConnectorJob {
        job_id: Uuid::now_v7(),
        connector_instance_id: config.connector_instance_id,
        installation_id: config.installation_id,
        connector_type: inventory::connector_type(Provider::VertexAgentEngine).into(),
        mode: tally_store_postgres::ConnectorJobMode::OneShot,
        schedule_seconds: None,
        next_run_at: Utc::now(),
        lease_owner: Uuid::now_v7(),
        lease_until: Utc::now() + Duration::minutes(5),
        config_refs: refs.clone(),
        credentials: None,
        attempt_count: 0,
        consecutive_failures: 0,
    }
}
async fn setup() -> (PostgresStore, VendorImportConfig) {
    let url = std::env::var("TALLY_SAAS_COLLECTOR_TEST_POSTGRES_URL").unwrap();
    assert!(url.ends_with("/tally_saas_collector_test"));
    let store = PostgresStore::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let identity = store.get_or_create_installation_identity().await.unwrap();
    let source = Uuid::now_v7();
    store
        .register_connector(
            identity.installation_id,
            source,
            &inventory::descriptor(Provider::VertexAgentEngine),
        )
        .await
        .unwrap();
    let config = VendorImportConfig {
        installation_id: identity.installation_id,
        connector_instance_id: source,
        implementation_version: env!("CARGO_PKG_VERSION").into(),
        source_lineage_id: Some("saas:vertex_agent_engine".into()),
        received_at: Utc::now(),
        checkpoint: Cursor(String::new()),
        pseudonymization_key: PseudonymizationKey::new(identity.pseudonymization_key()).unwrap(),
    };
    (store, config)
}
#[allow(clippy::too_many_lines)]
async fn collect(
    store: &PostgresStore,
    config: &VendorImportConfig,
    mode: &'static str,
) -> Vec<Observation> {
    let (origin, task) = fixture(mode).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut cursor = RunCursor::new(Provider::VertexAgentEngine, TENANT);
    cursor.observed_at = Utc::now() - Duration::minutes(1);
    let refs = json!({"kind":"saas_inventory_v1","provider":"vertex_agent_engine","region":REGION});
    cursor.configuration_digest = configuration_digest(&refs, TENANT, None).unwrap();
    let mut rows = vec![];
    let mut before = String::new();
    for _ in 0..40 {
        let collection = PagedCollection {
            provider: Provider::VertexAgentEngine,
            tenant_id: TENANT.into(),
            observed_at: cursor.observed_at,
            run_id: cursor.run_id,
            sequence: cursor.sequence,
            previous_digest: cursor.previous_digest.clone(),
            status: SnapshotRunStatus::Running,
            pages: vec![],
            completed_traversals: vec![],
        };
        let mut session = Session {
            store,
            config: config.clone(),
            cursor,
            collection,
        };
        if serde_json::to_value(&session.cursor.state).unwrap()["finished"] == true {
            // Finalize previously admitted scope pages even if Google credentials expired/vanished.
            let broken = JobCredentials(BTreeMap::from([(
                "gcp_service_account_json".into(),
                "invalid".into(),
            )]));
            vertex::step(&mut session, &broken, &client, &leased(config, &refs))
                .await
                .unwrap();
        } else {
            vertex::step_with_token(
                &mut session,
                &client,
                &origin,
                REGION,
                "FIXTURE_TOKEN_CANARY",
            )
            .await
            .unwrap();
        }
        if session.cursor.done && session.collection.status == SnapshotRunStatus::Running {
            session.collection.status = SnapshotRunStatus::Complete;
        }
        let (_, outcome) = project_step(&mut session).await.unwrap();
        let checkpoint = inventory::import_checkpoint(&outcome.batch.observations).unwrap();
        session.cursor.previous_digest = Some(checkpoint.previous_digest);
        session.cursor.sequence = checkpoint.next_sequence;
        let after = session.cursor.encode().unwrap();
        let projection = serde_json::to_value(&session.collection).unwrap();
        assert!(!projection.to_string().contains("CANARY"));
        store
            .queue_saas_page(
                config.installation_id,
                config.connector_instance_id,
                &before,
                &after,
                &projection,
            )
            .await
            .unwrap();
        let (saved, queued) = store
            .saas_pending_page(
                config.installation_id,
                config.connector_instance_id,
                &before,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(queued, after);
        assert_eq!(saved, projection);
        if session.cursor.sequence == 1 {
            // Production preparation replays the outbox without requiring an application secret.
            let job = leased(config, &refs);
            let credentials = JobCredentials(BTreeMap::from([("tenant_id".into(), TENANT.into())]));
            let PreparedJob::Source {
                input, checkpoint, ..
            } = prepare(store, &credentials, &client, &job).await.unwrap()
            else {
                panic!("unexpected inventory preparation");
            };
            assert_eq!(serde_json::from_slice::<Value>(&input).unwrap(), projection);
            assert_eq!(checkpoint, after);
        }
        for _ in 0..2 {
            store
                .record_identity_observations(&outcome.batch.observations)
                .await
                .unwrap();
        }
        assert!(
            store
                .saas_pending_page(config.installation_id, config.connector_instance_id, &after)
                .await
                .unwrap()
                .is_none()
        );
        rows.extend(outcome.batch.observations);
        cursor = RunCursor::decode(&after).unwrap().unwrap();
        before = after;
        if cursor.done {
            break;
        }
    }
    assert!(cursor.done);
    task.abort();
    rows
}
fn record(rows: &[Observation]) -> &tally_core::SaasInventoryObservation {
    rows.iter()
        .find_map(|o| o.saas_inventory.as_ref().filter(|p| p.entity_key.is_some()))
        .unwrap()
}
#[tokio::test]
#[ignore = "requires disposable TALLY_SAAS_COLLECTOR_TEST_POSTGRES_URL"]
async fn vertex_scoped_pages_replay_and_complete_empty_retirement() {
    let (store, config) = setup().await;
    let rows = collect(&store, &config, "throttle").await;
    assert_eq!(
        rows.iter()
            .filter(|o| o.saas_inventory.as_ref().unwrap().entity_key.is_some())
            .count(),
        102
    );
    assert!(rows.iter().all(|o| o.actor.is_empty()
        && o.agent.is_empty()
        && o.mcp.is_none()
        && !o.service.ai_request));
    let item = record(&rows);
    assert_eq!(item.scope_id, "reasoning-engines:us-central1");
    assert_eq!(
        store
            .saas_inventory_context(
                config.installation_id,
                config.connector_instance_id,
                item,
                Utc::now()
            )
            .await
            .unwrap()
            .state,
        "reported_present"
    );
    collect(&store, &config, "empty-object").await;
    assert_eq!(
        store
            .saas_inventory_context(
                config.installation_id,
                config.connector_instance_id,
                item,
                Utc::now()
            )
            .await
            .unwrap()
            .state,
        "no_longer_reported"
    );
}
#[tokio::test]
#[ignore = "requires disposable TALLY_SAAS_COLLECTOR_TEST_POSTGRES_URL"]
async fn vertex_failed_foreign_duplicate_and_looped_pages_preserve_inventory() {
    let (store, config) = setup().await;
    let initial = collect(&store, &config, "small").await;
    for mode in [
        "denied",
        "wrong-project",
        "wrong-region",
        "bad-token",
        "null-array",
        "error-envelope",
        "redirect",
        "duplicate",
        "token-loop",
        "missing-array",
        "malformed-date",
    ] {
        let rows = collect(&store, &config, mode).await;
        assert!(
            rows.iter()
                .any(|o| match &o.saas_inventory.as_ref().unwrap().evidence {
                    Evidence::SnapshotPage(p) =>
                        p.snapshot.status != tally_core::SnapshotCollectionStatus::Complete,
                    Evidence::CollectionProgress(p) => p.status == SnapshotRunStatus::Incomplete,
                    Evidence::Record(_) => false,
                }),
            "{mode}"
        );
        assert_eq!(
            store
                .saas_inventory_context(
                    config.installation_id,
                    config.connector_instance_id,
                    record(&initial),
                    Utc::now()
                )
                .await
                .unwrap()
                .state,
            "reported_present",
            "{mode}"
        );
    }
}
