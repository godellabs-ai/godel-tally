//! Real `PostgreSQL`: no provider credentials or live `SaaS` tenant required.
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use tally_connectors::{Cursor, PseudonymizationKey, VendorImportConfig, saas_inventory};
use tally_core::{
    Observation, SaasInventoryEvidence as Evidence, SaasInventoryProvider as Provider,
};
use tally_store_postgres::PostgresStore;
use uuid::Uuid;
fn seat(id: usize) -> Value {
    json!({"type":"seat_assignment","id":format!("seat-{id}"),"app":{"id":"copilot","name":"GitHub Copilot","domains":[]},"subject":{"kind":"user","id":format!("user-{id}"),"email":format!("person{id}@example.com")},"status":"assigned"})
}
fn collection(at: chrono::DateTime<Utc>, records: Vec<Value>) -> Value {
    let examined = records.len();
    let records = Value::Array(records);
    json!({"provider":"generic","tenant_id":"corp","observed_at":at,"run_id":Uuid::now_v7(),"sequence":0,"previous_digest":null,"status":"complete","completed_traversals":[],"pages":[{"dataset":"seats","scope_kind":"tenant","scope_id":"tenant","page_number":0,"previous_digest":null,"source_page_key":"a".repeat(64),"final_page":true,"status":"complete","examined":examined,"records":records}]})
}
fn normalize(value: &Value, c: &VendorImportConfig) -> Vec<Observation> {
    saas_inventory::import_json(&serde_json::to_vec(value).unwrap(), Provider::Generic, c)
        .unwrap()
        .batch
        .observations
}
#[tokio::test]
#[ignore = "requires disposable TALLY_SAAS_TEST_POSTGRES_URL ending in tally_saas_test"]
#[allow(clippy::too_many_lines)]
async fn saas_membership_is_atomic_replay_safe_and_preserves_failed_coverage() {
    let url = std::env::var("TALLY_SAAS_TEST_POSTGRES_URL").unwrap();
    assert!(url.ends_with("/tally_saas_test"));
    let store = PostgresStore::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let identity = store.get_or_create_installation_identity().await.unwrap();
    let installation = identity.installation_id;
    let connector = Uuid::now_v7();
    store
        .register_connector(
            installation,
            connector,
            &saas_inventory::descriptor(Provider::Generic),
        )
        .await
        .unwrap();
    let at = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap()
        - Duration::hours(2);
    let mut c = VendorImportConfig {
        installation_id: installation,
        connector_instance_id: connector,
        implementation_version: "test".into(),
        source_lineage_id: None,
        received_at: at + Duration::seconds(1),
        checkpoint: Cursor("test".into()),
        pseudonymization_key: PseudonymizationKey::new(identity.pseudonymization_key()).unwrap(),
    };
    let baseline = normalize(&collection(at, vec![seat(9999)]), &c);
    store.record_identity_observations(&baseline).await.unwrap();
    let old = baseline
        .iter()
        .find_map(|o| o.saas_inventory.as_ref().filter(|p| p.entity_key.is_some()))
        .unwrap();
    assert_eq!(
        store
            .saas_inventory_context(installation, connector, old, Utc::now())
            .await
            .unwrap()
            .state,
        "reported_present"
    );
    let mut run = collection(at + Duration::minutes(1), (0..500).map(seat).collect());
    run["status"] = json!("running");
    run["pages"][0]["final_page"] = json!(false);
    c.received_at = at + Duration::minutes(1) + Duration::seconds(1);
    let first = normalize(&run, &c);
    store.record_identity_observations(&first).await.unwrap();
    store.record_identity_observations(&first).await.unwrap();
    let checkpoint = saas_inventory::import_checkpoint(&first).unwrap();
    let pending = first
        .iter()
        .find_map(|o| o.saas_inventory.as_ref().filter(|p| p.entity_key.is_some()))
        .unwrap();
    assert_eq!(
        store
            .saas_inventory_context(installation, connector, pending, Utc::now())
            .await
            .unwrap()
            .state,
        "collection_in_progress"
    );
    assert_eq!(
        store
            .saas_inventory_context(installation, connector, old, Utc::now())
            .await
            .unwrap()
            .state,
        "reported_present"
    );
    // Modified records cannot ride an unchanged successful replay manifest.
    let mut forged = first.clone();
    if let Evidence::Record(tally_core::SaasInventoryRecord::SeatAssignment { plan, .. }) =
        &mut forged
            .iter_mut()
            .find_map(|o| o.saas_inventory.as_mut().filter(|p| p.entity_key.is_some()))
            .unwrap()
            .evidence
    {
        *plan = Some("forged".into());
    }
    assert!(store.record_identity_observations(&forged).await.is_err());
    let mut wrong = run.clone();
    wrong["sequence"] = json!(1);
    wrong["previous_digest"] = json!("f".repeat(64));
    wrong["pages"][0]["page_number"] = json!(1);
    wrong["pages"][0]["previous_digest"] = json!(checkpoint.scopes[0].previous_digest);
    wrong["pages"][0]["source_page_key"] = json!("b".repeat(64));
    wrong["pages"][0]["records"] = json!([seat(500)]);
    wrong["pages"][0]["examined"] = json!(1);
    assert!(
        store
            .record_identity_observations(&normalize(&wrong, &c))
            .await
            .is_err()
    );
    run = wrong;
    run["previous_digest"] = json!(checkpoint.previous_digest);
    run["status"] = json!("complete");
    run["pages"][0]["final_page"] = json!(true);
    c.received_at += Duration::seconds(1);
    let second = normalize(&run, &c);
    drop(store);
    let store = PostgresStore::connect(&url).await.unwrap();
    store.record_identity_observations(&second).await.unwrap();
    assert_eq!(
        store
            .saas_inventory_context(installation, connector, pending, Utc::now())
            .await
            .unwrap()
            .state,
        "reported_present"
    );
    assert_eq!(
        store
            .saas_inventory_context(installation, connector, old, Utc::now())
            .await
            .unwrap()
            .state,
        "no_longer_reported"
    );
    let coverage = store.saas_inventory_coverage(installation).await.unwrap();
    let scope = coverage
        .iter()
        .find(|v| v.connector_instance_id == connector)
        .unwrap();
    assert_eq!((scope.matched, scope.pages, scope.complete), (501, 2, 1));
    assert_eq!(
        store
            .saas_inventory_runs(installation)
            .await
            .unwrap()
            .iter()
            .find(|v| v.connector_instance_id == connector)
            .unwrap()
            .status,
        "complete"
    );
    // Before the final page was received the prior complete membership remains authoritative.
    assert_eq!(
        store
            .saas_inventory_context(
                installation,
                connector,
                old,
                c.received_at - Duration::milliseconds(1)
            )
            .await
            .unwrap()
            .state,
        "reported_present"
    );
    let mut denied = collection(at + Duration::minutes(2), vec![]);
    denied["pages"][0]["status"] = json!("access_denied");
    c.received_at = at + Duration::minutes(2) + Duration::seconds(1);
    store
        .record_identity_observations(&normalize(&denied, &c))
        .await
        .unwrap();
    let ctx = store
        .saas_inventory_context(installation, connector, pending, Utc::now())
        .await
        .unwrap();
    assert_eq!(ctx.state, "reported_present");
    assert_eq!(ctx.collection_status, "access_denied");
    // A complete empty snapshot, in contrast, retires prior membership.
    c.received_at = at + Duration::minutes(3) + Duration::seconds(1);
    store
        .record_identity_observations(&normalize(
            &collection(at + Duration::minutes(3), vec![]),
            &c,
        ))
        .await
        .unwrap();
    assert_eq!(
        store
            .saas_inventory_context(installation, connector, pending, Utc::now())
            .await
            .unwrap()
            .state,
        "no_longer_reported"
    );
    // The durable outbox accepts only a bounded, identified metadata projection.
    let queued = collection(at + Duration::minutes(4), vec![seat(42)]);
    store
        .queue_saas_page(installation, connector, "before", "after", &queued)
        .await
        .unwrap();
    store
        .queue_saas_page(installation, connector, "before", "after", &queued)
        .await
        .unwrap();
    assert_eq!(
        store
            .saas_pending_page(installation, connector, "before")
            .await
            .unwrap()
            .unwrap()
            .0,
        queued
    );
    assert!(
        store
            .saas_pending_page(installation, connector, "different")
            .await
            .is_err()
    );
    assert!(
        store
            .saas_pending_page(installation, connector, "after")
            .await
            .unwrap()
            .is_none()
    );
    let mut untrusted = queued.clone();
    untrusted["pages"][0]["records"][0]["subject"]["email"] = json!("not an email");
    assert!(
        store
            .queue_saas_page(installation, connector, "before", "after", &untrusted)
            .await
            .is_err()
    );
    let mut interrupted = collection(at + Duration::minutes(5), vec![seat(42)]);
    interrupted["status"] = json!("running");
    interrupted["pages"][0]["final_page"] = json!(false);
    c.received_at = at + Duration::minutes(5) + Duration::seconds(1);
    let interrupted_rows = normalize(&interrupted, &c);
    store
        .record_identity_observations(&interrupted_rows)
        .await
        .unwrap();
    let checkpoint = saas_inventory::import_checkpoint(&interrupted_rows).unwrap();
    assert!(
        store
            .saas_run_resumable(
                installation,
                connector,
                checkpoint.run_id,
                checkpoint.next_sequence,
                Some(&checkpoint.previous_digest)
            )
            .await
            .unwrap()
    );
    store
        .put_connector_job(&tally_store_postgres::ConnectorJobSpec {
            job_id: Uuid::now_v7(),
            connector_instance_id: connector,
            mode: tally_store_postgres::ConnectorJobMode::Scheduled,
            status: tally_store_postgres::ConnectorJobStatus::Enabled,
            schedule_seconds: Some(3600),
            next_run_at: Some(Utc::now() + Duration::days(1)),
            config_refs: json!({"kind":"saas_inventory_v1","provider":"generic"}),
            credentials: None,
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
    store
        .set_connector_paused(installation, connector, true, Utc::now())
        .await
        .unwrap();
    assert!(
        !store
            .saas_run_resumable(
                installation,
                connector,
                checkpoint.run_id,
                checkpoint.next_sequence,
                Some(&checkpoint.previous_digest)
            )
            .await
            .unwrap()
    );
    assert_eq!(
        store
            .saas_inventory_context(installation, connector, pending, Utc::now())
            .await
            .unwrap()
            .state,
        "source_disabled"
    );
    store
        .maintain_identity_history(installation, 1, 1)
        .await
        .unwrap();
    assert!(
        store
            .saas_inventory_coverage(installation)
            .await
            .unwrap()
            .iter()
            .any(|v| v.connector_instance_id == connector && v.incomplete == 1)
    );

    sqlx::query("DELETE FROM connector_states WHERE connector_instance_id=$1")
        .bind(connector)
        .execute(store.pool())
        .await
        .unwrap();
    assert_eq!(
        store
            .saas_inventory_context(installation, connector, pending, Utc::now())
            .await
            .unwrap()
            .state,
        "source_deleted"
    );
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM saas_collection_runs WHERE connector_instance_id=$1",
    )
    .bind(connector)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(left, 0);
}
