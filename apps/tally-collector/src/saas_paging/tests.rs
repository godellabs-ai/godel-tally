//! HTTP fixtures run the production Teams state machine against real PostgreSQL.
use super::*;
use axum::{
    Json, Router,
    extract::{OriginalUri, Query},
    http::{HeaderMap, StatusCode},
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
use tally_core::{Observation, SaasInventoryRecord, SnapshotCollectionStatus as Status};
const TENANT: &str = "33333333-3333-4333-8333-333333333333";
const GROUP: &str = "44444444-4444-4444-8444-444444444444";
const OTHER: &str = "55555555-5555-4555-8555-555555555555";
const USER: &str = "66666666-6666-4666-8666-666666666666";
fn application(id: usize) -> Value {
    json!({"id":format!("install-{id}"),"teamsApp":{"id":format!("app-{id}"),"displayName":"ChatGPT"},"teamsAppDefinition":{"version":"1.0","description":"SECRET-CANARY","authorization":{"permissions":"SECRET-CANARY"}}})
}
pub(super) async fn fixture(mode: &'static str) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let base = origin.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let router = Router::new().fallback(get(move |OriginalUri(uri):OriginalUri, Query(query):Query<BTreeMap<String,String>>, headers:HeaderMap| {
        let base=base.clone(); let calls=Arc::clone(&calls);
        async move {
            assert_eq!(headers["authorization"],"Bearer fixture-token");
            let body = match uri.path() {
                "/v1.0/teams" => {
                    if mode=="empty" {json!({"value":[]})}
                    else if query.contains_key("$skiptoken") {
                        if mode=="root-denied" {return (StatusCode::FORBIDDEN,Json(json!({"error":"SECRET-CANARY"})));}
                        json!({"value":[{"id":OTHER,"description":"SECRET-CANARY"}]})
                    } else {assert_eq!(query["$select"],"id"); assert_eq!(query["$top"],"20"); json!({"value":[{"id":GROUP}],"@odata.nextLink":format!("{base}/v1.0/teams?$skiptoken=second")})}
                }
                "/v1.0/users" => {assert_ne!(mode,"empty");assert_eq!(query["$select"],"id");json!({"value":[{"id":USER,"userPrincipalName":"CANARY@example.test"}]})}
                path if path==format!("/v1.0/teams/{GROUP}/installedApps") => {
                    assert!(!query.contains_key("$top"));
                    if query.contains_key("$skiptoken") {
                        if mode=="denied" {return (StatusCode::FORBIDDEN,Json(json!({"error":"SECRET-CANARY"})));}
                        json!({"value":[application(999)],"@odata.nextLink":format!("{base}{path}?$skiptoken=loop")})
                    } else if mode=="denied" || mode=="cycle" {json!({"value":[application(0)],"@odata.nextLink":format!("{base}{path}?$skiptoken=loop")})}
                    else if mode=="unsafe" {json!({"value":[application(0)],"@odata.nextLink":"https://attacker.invalid/v1.0/teams"})}
                    else {
                        assert_eq!(query["$expand"],"teamsApp,teamsAppDefinition");
                        let count = if mode=="small" {1} else {501};
                        let mut rows:Vec<_>=(0..count).map(application).collect();
                        rows.push(json!({"id":"ordinary","teamsApp":{"id":"ordinary","displayName":"Ordinary CANARY"}}));
                        if mode=="changed" && calls.fetch_add(1,Ordering::SeqCst)>0 {rows[0]["teamsApp"]["displayName"]=json!("Claude");}
                        json!({"value":rows})
                    }
                }
                path if path==format!("/v1.0/teams/{OTHER}/installedApps") => json!({"value":[]}),
                path if path==format!("/v1.0/users/{USER}/teamwork/installedApps") => json!({"value":[application(1)]}),
                _ => return (StatusCode::NOT_FOUND,Json(json!({"error":"unexpected fixture path"}))),
            };
            (StatusCode::OK,Json(body))
        }
    }));
    (
        origin,
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        }),
    )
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
            &inventory::descriptor(Provider::Teams),
        )
        .await
        .unwrap();
    let config = VendorImportConfig {
        installation_id: identity.installation_id,
        connector_instance_id: source,
        implementation_version: env!("CARGO_PKG_VERSION").into(),
        source_lineage_id: Some("saas:teams".into()),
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
    users: bool,
) -> Vec<Observation> {
    let (origin, task) = fixture(mode).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut cursor = RunCursor::new(Provider::Teams, TENANT);
    cursor.observed_at = Utc::now() - Duration::minutes(1);
    let refs = json!({"kind":"saas_inventory_v1","provider":"teams","collect_user_apps":users});
    cursor.configuration_digest = configuration_digest(&refs, TENANT, None).unwrap();
    let mut rows = vec![];
    let mut before = String::new();
    for _ in 0..40 {
        let collection = PagedCollection {
            provider: Provider::Teams,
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
        teams::step_with_token(&mut session, &client, &origin, "fixture-token", users)
            .await
            .unwrap();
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
            let job = LeasedConnectorJob {
                job_id: Uuid::now_v7(),
                connector_instance_id: config.connector_instance_id,
                installation_id: config.installation_id,
                connector_type: inventory::connector_type(Provider::Teams).into(),
                mode: tally_store_postgres::ConnectorJobMode::OneShot,
                schedule_seconds: None,
                next_run_at: Utc::now(),
                lease_owner: Uuid::now_v7(),
                lease_until: Utc::now() + Duration::minutes(5),
                config_refs: refs.clone(),
                credentials: None,
                attempt_count: 0,
                consecutive_failures: 0,
            };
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
fn record(rows: &[Observation], kind: ScopeKind) -> &Observation {
    rows.iter()
        .find(|o| {
            o.saas_inventory
                .as_ref()
                .is_some_and(|p| p.scope_kind == kind && p.entity_key.is_some())
        })
        .unwrap()
}
#[tokio::test]
#[ignore = "requires disposable TALLY_SAAS_COLLECTOR_TEST_POSTGRES_URL"]
async fn teams_paging_chunking_user_associations_and_scope_retirement() {
    let (store, config) = setup().await;
    let rows = collect(&store, &config, "normal", true).await;
    assert_eq!(
        rows.iter()
            .filter(|o| o.saas_inventory.as_ref().unwrap().entity_key.is_some())
            .count(),
        502
    );
    assert!(
        rows.iter()
            .all(|o| o.actor.is_empty() && !o.service.ai_request && o.mcp.is_none())
    );
    let group = record(&rows, ScopeKind::Group)
        .saas_inventory
        .as_ref()
        .unwrap();
    let user = record(&rows, ScopeKind::User)
        .saas_inventory
        .as_ref()
        .unwrap();
    let Evidence::Record(SaasInventoryRecord::ApplicationInstallation {
        subject: Some(subject),
        ..
    }) = &user.evidence
    else {
        panic!("user installation")
    };
    assert_eq!(subject.source_id, USER);
    assert_eq!(
        subject.identity.as_ref().unwrap().source_subject.as_deref(),
        Some(USER)
    );
    assert_eq!(
        store
            .saas_inventory_context(
                config.installation_id,
                config.connector_instance_id,
                group,
                Utc::now()
            )
            .await
            .unwrap()
            .state,
        "reported_present"
    );
    let removed = collect(&store, &config, "empty", false).await;
    assert!(removed.iter().any(|o|matches!(&o.saas_inventory.as_ref().unwrap().evidence,Evidence::SnapshotPage(p) if p.snapshot.status==Status::NotCollected)));
    assert_eq!(
        store
            .saas_inventory_context(
                config.installation_id,
                config.connector_instance_id,
                group,
                Utc::now()
            )
            .await
            .unwrap()
            .state,
        "no_longer_reported"
    );
    assert_eq!(
        store
            .saas_inventory_context(
                config.installation_id,
                config.connector_instance_id,
                user,
                Utc::now()
            )
            .await
            .unwrap()
            .state,
        "reported_present"
    );
}
#[tokio::test]
#[ignore = "requires disposable TALLY_SAAS_COLLECTOR_TEST_POSTGRES_URL"]
async fn teams_failed_and_changing_pages_preserve_prior_inventory() {
    let (store, config) = setup().await;
    let rows = collect(&store, &config, "small", false).await;
    let original = record(&rows, ScopeKind::Group)
        .saas_inventory
        .as_ref()
        .unwrap();
    for mode in ["denied", "changed", "unsafe", "cycle", "root-denied"] {
        let result = collect(&store, &config, mode, false).await;
        let state = store
            .saas_inventory_context(
                config.installation_id,
                config.connector_instance_id,
                original,
                Utc::now(),
            )
            .await
            .unwrap();
        assert_eq!(state.state, "reported_present", "{mode}");
        assert!(
            result
                .iter()
                .any(|o| match &o.saas_inventory.as_ref().unwrap().evidence {
                    Evidence::SnapshotPage(p) =>
                        matches!(p.snapshot.status, Status::AccessDenied | Status::Incomplete),
                    Evidence::CollectionProgress(p) => p.status == SnapshotRunStatus::Incomplete,
                    Evidence::Record(_) => false,
                }),
            "{mode}"
        );
    }
}
#[test]
fn teams_cursor_does_not_enable_other_source_contracts() {
    let cursor = RunCursor::new(Provider::Teams, TENANT);
    let encoded = cursor.encode().unwrap();
    assert!(cursor_has_more(&encoded));
    assert!(!cursor_has_more("oauth-page:invalid"));
    assert!(RunCursor::decode("saas-page:invalid").is_err());
}
