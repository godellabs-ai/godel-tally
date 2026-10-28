//! Production GitHub state machine with controlled HTTP and real PostgreSQL.
use super::*;
use axum::{
    Json, Router,
    extract::{OriginalUri, Query},
    http::{HeaderMap, HeaderValue, StatusCode},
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
use tally_core::{Observation, SaasInventoryRecord, SnapshotCollectionStatus as Status};
const TENANT: &str = "12345";
fn installation(id: usize) -> Value {
    json!({"id":id+1,"app_id":id+1000,"app_slug":if id==101 {"Ordinary-CANARY"} else if id==100 {"coderabbitai"} else {"cursor"},"account":{"id":12345,"type":"Organization","login":"example-org"},"target_id":12345,"target_type":"Organization","created_at":"2026-10-01T10:00:00Z","updated_at":"2026-10-02T10:00:00Z","suspended_at":if id==0 {Some("2026-10-03T10:00:00Z")} else {None},"permissions":{"contents":"CANARY"},"single_file_name":"CANARY"})
}
fn seat(id: usize) -> Value {
    json!({"assignee":{"id":id+5000,"login":format!("member-{id}"),"type":"User","email":"CANARY@example.test"},"created_at":"2026-10-01T10:00:00Z","plan_type":"business","pending_cancellation_date":"2030-01-01","last_activity_at":"CANARY","last_activity_editor":"CANARY","last_authenticated_at":"CANARY","assigning_team":{"name":"CANARY"}})
}
pub(super) async fn fixture(mode: &'static str) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let base = origin.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let router=Router::new().fallback(get(move |OriginalUri(uri):OriginalUri,Query(query):Query<BTreeMap<String,String>>,headers:HeaderMap| {
        let base=base.clone();let calls=Arc::clone(&calls);
        async move {
            assert_eq!(headers["authorization"],"Bearer fixture-token");
            assert_eq!(headers["x-github-api-version"],"2026-03-10");
            assert_eq!(headers["accept"],"application/vnd.github+json");
            if uri.path()=="/orgs/example-org" {return Json(json!({"id":if mode=="wrong-org"{54321}else{12345},"login":"example-org","type":"Organization","billing_email":"CANARY@example.test"})).into_response();}
            let apps=uri.path()=="/orgs/example-org/installations";
            assert!(apps || uri.path()=="/orgs/example-org/copilot/billing/seats");
            assert_eq!(query["per_page"],"100");let page=query["page"].parse::<usize>().unwrap();
            if mode=="denied" && apps && page==2 {return (StatusCode::FORBIDDEN,Json(json!({"message":"CANARY"}))).into_response();}
            if mode=="throttle" && calls.fetch_add(1,Ordering::SeqCst)==0 {let mut r=StatusCode::TOO_MANY_REQUESTS.into_response();r.headers_mut().insert("retry-after",HeaderValue::from_static("1"));return r;}
            let total=if mode=="empty"{0}else if mode=="small"{1}else if apps{102}else{101};
            let start=(page-1)*100;let end=(start+100).min(total);
            let mut rows:Vec<_>=(start..end).map(if apps{installation}else{seat}).collect();
            if mode=="duplicate" && apps && page==2 {rows[0]=installation(0);}
            if mode=="wrong-target" && apps && !rows.is_empty(){rows[0]["target_id"]=json!(54321);}
            if mode=="malformed-seat" && !apps && page==2{rows[0]["pending_cancellation_date"]=json!("yesterday");}
            let declared=if mode=="changed-total" && apps && page==2{total+1}else{total};
            let mut response=Json(if apps{json!({"total_count":declared,"installations":rows})}else{json!({"total_seats":declared,"seats":rows})}).into_response();
            if end<total {
                let next=if mode=="unsafe" && apps{"https://attacker.invalid/token".into()}else{format!("{base}{}?per_page=100&page={}",uri.path(),page+1)};
                response.headers_mut().insert("link",format!("<{next}>; rel=\"next\"").parse().unwrap());
            }
            response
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
            &inventory::descriptor(Provider::GitHub),
        )
        .await
        .unwrap();
    let config = VendorImportConfig {
        installation_id: identity.installation_id,
        connector_instance_id: source,
        implementation_version: env!("CARGO_PKG_VERSION").into(),
        source_lineage_id: Some("saas:github".into()),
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
    let mut cursor = RunCursor::new(Provider::GitHub, TENANT);
    cursor.observed_at = Utc::now() - Duration::minutes(1);
    let refs =
        json!({"kind":"saas_inventory_v1","provider":"github","collect_copilot_seats":users});
    cursor.configuration_digest = configuration_digest(&refs, TENANT, Some("example-org")).unwrap();
    let mut rows = vec![];
    let mut before = String::new();
    for _ in 0..40 {
        let collection = PagedCollection {
            provider: Provider::GitHub,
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
        github::step_with_token(
            &mut session,
            &client,
            &origin,
            "example-org",
            "fixture-token",
            users,
        )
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
                connector_type: inventory::connector_type(Provider::GitHub).into(),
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
            let credentials = JobCredentials(BTreeMap::from([
                ("tenant_id".into(), TENANT.into()),
                ("organization".into(), "example-org".into()),
            ]));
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

fn record(rows: &[Observation], dataset: Dataset) -> &tally_core::SaasInventoryObservation {
    rows.iter()
        .find_map(|o| {
            o.saas_inventory
                .as_ref()
                .filter(|p| p.dataset == dataset && p.entity_key.is_some())
        })
        .unwrap()
}
#[tokio::test]
#[ignore = "requires disposable TALLY_SAAS_COLLECTOR_TEST_POSTGRES_URL"]
async fn github_pages_outbox_scoped_seats_and_empty_snapshots() {
    let (store, config) = setup().await;
    let rows = collect(&store, &config, "throttle", true).await;
    assert_eq!(
        rows.iter()
            .filter(|o| o.saas_inventory.as_ref().unwrap().entity_key.is_some())
            .count(),
        202
    );
    assert!(
        rows.iter()
            .all(|o| o.actor.is_empty() && !o.service.ai_request)
    );
    let app = record(&rows, Dataset::Applications);
    let seat = record(&rows, Dataset::Seats);
    let Evidence::Record(SaasInventoryRecord::SeatAssignment {
        subject,
        pending_cancellation_date,
        status,
        ..
    }) = &seat.evidence
    else {
        panic!("seat");
    };
    assert_eq!(*status, tally_core::SaasResourceStatus::Assigned);
    assert!(pending_cancellation_date.is_some());
    assert!(subject.identity.as_ref().unwrap().email.is_none());
    collect(&store, &config, "empty", false).await;
    assert_eq!(
        store
            .saas_inventory_context(
                config.installation_id,
                config.connector_instance_id,
                app,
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
                seat,
                Utc::now()
            )
            .await
            .unwrap()
            .state,
        "reported_present"
    );
    collect(&store, &config, "empty", true).await;
    assert_eq!(
        store
            .saas_inventory_context(
                config.installation_id,
                config.connector_instance_id,
                seat,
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
async fn github_failed_changed_duplicate_and_foreign_pages_preserve_inventory() {
    let (store, config) = setup().await;
    let original = collect(&store, &config, "small", true).await;
    for mode in [
        "denied",
        "changed-total",
        "duplicate",
        "unsafe",
        "wrong-org",
        "wrong-target",
        "malformed-seat",
    ] {
        let rows = collect(&store, &config, mode, true).await;
        let dataset = if mode == "malformed-seat" {
            Dataset::Seats
        } else {
            Dataset::Applications
        };
        assert_eq!(
            store
                .saas_inventory_context(
                    config.installation_id,
                    config.connector_instance_id,
                    record(&original, dataset),
                    Utc::now()
                )
                .await
                .unwrap()
                .state,
            if dataset == Dataset::Applications {
                "reported_suspended"
            } else {
                "reported_present"
            },
            "{mode}"
        );
        assert!(
            rows.iter()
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
fn acquisition_cursor_and_configuration_bind_provider_and_source() {
    for provider in [Provider::Teams, Provider::GitHub] {
        let original = RunCursor::new(provider, TENANT);
        let saved = original.encode().unwrap();
        let restored = RunCursor::decode(&saved).unwrap().unwrap();
        assert_eq!(restored.provider, provider);
        assert_eq!(saved, restored.encode().unwrap());
    }
    let refs = json!({"kind":"saas_inventory_v1","provider":"github","collect_copilot_seats":true});
    let original = configuration_digest(&refs, TENANT, Some("example-org")).unwrap();
    assert_ne!(
        original,
        configuration_digest(&refs, "54321", Some("example-org")).unwrap()
    );
    assert_ne!(
        original,
        configuration_digest(&refs, TENANT, Some("renamed-org")).unwrap()
    );
}
