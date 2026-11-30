//! Real PostgreSQL paging with signed AWS HTTP contract fixtures; no AWS account is contacted.
use super::*;
use axum::{
    Json, Router,
    extract::{OriginalUri, Query},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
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
const REGION: &str = "us-east-1";
pub(super) fn credentials() -> aws_config::SdkConfig {
    aws_config::SdkConfig::builder()
        .region(aws_config::Region::new(REGION))
        .credentials_provider(
            aws_credential_types::provider::SharedCredentialsProvider::new(
                aws_credential_types::Credentials::new(
                    "TALLYTESTACCESSKEY",
                    "fixtureSigningSecretNotReal00000000000000",
                    Some("FIXTURE_SESSION_CANARY".into()),
                    None,
                    "fixture",
                ),
            ),
        )
        .build()
}
fn runtime(id: usize) -> Value {
    json!({"agentRuntimeArn":format!("arn:aws:bedrock-agentcore:{REGION}:{TENANT}:runtime/Runtime_{id}-0123456789"),"agentRuntimeId":format!("Runtime_{id}-0123456789"),"agentRuntimeName":format!("Runtime_{id}"),"agentRuntimeVersion":"2","description":"PRIVATE_AGENTCORE_CANARY","status":"READY","lastUpdatedAt":"2026-10-01T10:00:00.123456Z","environmentVariables":{"SECRET":"PRIVATE_AGENTCORE_CANARY"}})
}
pub(super) async fn fixture(mode: &'static str) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let count = Arc::new(AtomicUsize::new(0));
    let router=Router::new().fallback(post(move |OriginalUri(uri):OriginalUri,Query(query):Query<BTreeMap<String,String>>,headers:HeaderMap,body:String| {
        let count=Arc::clone(&count);
        async move {
            let auth=headers["authorization"].to_str().unwrap();
            assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=TALLYTESTACCESSKEY/"));
            assert!(auth.contains("Signature="));
            assert_eq!(headers["x-amz-security-token"],"FIXTURE_SESSION_CANARY");
            if uri.path()=="/" {
                assert!(auth.contains("/us-east-1/sts/aws4_request"));
                assert_eq!(body,"Action=GetCallerIdentity&Version=2011-06-15");
                let account=if mode=="wrong-account"{"999999999999"}else{TENANT};
                return ([("content-type","text/xml")],format!("<GetCallerIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><GetCallerIdentityResult><Account>{account}</Account><Arn>CANARY</Arn><UserId>CANARY</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>")).into_response();
            }
            assert_eq!(uri.path(),"/runtimes/");
            assert_eq!(body, "");
            assert!(auth.contains("/us-east-1/bedrock-agentcore/aws4_request"));
            assert_eq!(query["maxResults"],"100");
            let second=query.contains_key("nextToken");
            if second {assert_eq!(query["nextToken"],"second+/=");}
            if mode=="throttle" && count.fetch_add(1,Ordering::SeqCst)==0 {return StatusCode::TOO_MANY_REQUESTS.into_response();}
            if mode=="denied" && second {return StatusCode::FORBIDDEN.into_response();}
            if mode=="missing-array" {return Json(json!({"nextToken":null})).into_response();}
            let total=if mode=="empty"{0}else if mode=="small"{1}else{102};
            let mut rows:Vec<_>=(if second{100}else{0}..if second{total}else{total.min(100)}).map(runtime).collect();
            if mode=="duplicate" && second {rows[0]=runtime(0);}
            if mode=="wrong-region" && !rows.is_empty() {rows[0]["agentRuntimeArn"]=json!(format!("arn:aws:bedrock-agentcore:eu-west-1:{TENANT}:runtime/Runtime_0-0123456789"));}
            if mode=="malformed-date" && second {rows[0]["lastUpdatedAt"]=json!(0);}
            if mode=="wrong-id" && !rows.is_empty() {rows[0]["agentRuntimeId"]=json!("Other-0123456789");}
            let next=if !second && total>100 || mode=="token-loop" {Some("second+/=")}else{None};
            Json(json!({"agentRuntimes":rows,"nextToken":next})).into_response()
        }
    }));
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
        connector_type: inventory::connector_type(Provider::AwsAgentCore).into(),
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
            &inventory::descriptor(Provider::AwsAgentCore),
        )
        .await
        .unwrap();
    let config = VendorImportConfig {
        installation_id: identity.installation_id,
        connector_instance_id: source,
        implementation_version: env!("CARGO_PKG_VERSION").into(),
        source_lineage_id: Some("saas:aws_agent_core".into()),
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
    let mut cursor = RunCursor::new(Provider::AwsAgentCore, TENANT);
    cursor.observed_at = Utc::now() - Duration::minutes(1);
    let refs = json!({"kind":"saas_inventory_v1","provider":"aws_agent_core","region":REGION});
    cursor.configuration_digest = configuration_digest(&refs, TENANT, None).unwrap();
    let mut rows = vec![];
    let mut before = String::new();
    for _ in 0..40 {
        let collection = PagedCollection {
            provider: Provider::AwsAgentCore,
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
            // Finalize previously admitted scope pages even if AWS credentials expired/vanished.
            let broken = JobCredentials(BTreeMap::from([(
                "aws_access_key_id".into(),
                "invalid".into(),
            )]));
            agentcore::step(&mut session, &broken, &client, &leased(config, &refs))
                .await
                .unwrap();
        } else {
            agentcore::step_with_endpoints(
                &mut session,
                &client,
                &credentials(),
                REGION,
                &format!("{origin}/"),
                &origin,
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
async fn agentcore_signed_pages_replay_and_complete_empty_retirement() {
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
    assert_eq!(item.scope_id, "runtimes:us-east-1");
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
    collect(&store, &config, "empty").await;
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
async fn agentcore_failed_foreign_duplicate_and_looped_pages_preserve_inventory() {
    let (store, config) = setup().await;
    let initial = collect(&store, &config, "small").await;
    for mode in [
        "denied",
        "wrong-account",
        "wrong-region",
        "wrong-id",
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
