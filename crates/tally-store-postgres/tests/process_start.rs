//! Source-reported process starts may corroborate process identity, never request actors.
use chrono::{Duration, Utc};
use serde_json::json;
use tally_connectors::{
    Cursor, PseudonymizationKey, SecurityLogSource, VendorImportConfig, import_security_logs_json,
};
use tally_core::ActivityAttribution;
use tally_store_postgres::PostgresStore;
use uuid::Uuid;

#[tokio::test]
#[allow(clippy::too_many_lines)] // One database verifies identity isolation through deletion.
#[ignore = "requires TALLY_PROCESS_TEST_POSTGRES_URL pointing to a disposable database"]
async fn process_start_identity_replay_pid_reuse_time_conflict_and_source_deletion() {
    let store = PostgresStore::connect(&std::env::var("TALLY_PROCESS_TEST_POSTGRES_URL").unwrap())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let installation = store
        .get_or_create_installation_identity()
        .await
        .unwrap()
        .installation_id;
    let connector = Uuid::now_v7();
    let at = Utc::now() - Duration::minutes(10);
    let config = VendorImportConfig {
        installation_id: installation,
        connector_instance_id: connector,
        implementation_version: "test".into(),
        source_lineage_id: Some("process-fixture".into()),
        received_at: Utc::now(),
        checkpoint: Cursor("test".into()),
        pseudonymization_key: PseudonymizationKey::new(&[7; 32]).unwrap(),
    };
    let input = serde_json::to_vec(&json!([{"id":"start-1","observed_at":at,"host_id":"host-1","hostname":"process.example.test","user":"EXAMPLE\\alice","os":"WINDOWS","process":{"executable":"claude.exe","pid":"42","unique_id":"native-1","started_at":at},"candidate":{"kind":"agent","name":"Claude Code"}}])).unwrap();
    let start = import_security_logs_json(&input, SecurityLogSource::Rapid7Processes, &config)
        .unwrap()
        .batch
        .observations
        .remove(0);
    store
        .register_connector(
            installation,
            connector,
            &SecurityLogSource::Rapid7Processes.descriptor(),
        )
        .await
        .unwrap();
    for _ in 0..2 {
        store
            .record_identity_observations(std::slice::from_ref(&start))
            .await
            .unwrap();
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM endpoint_process_facts WHERE connector_instance_id=$1",
    )
    .bind(connector)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(count, 1);
    let mut contact = start.clone();
    contact.observation_id = Uuid::now_v7();
    contact.observed_at = at + Duration::minutes(1);
    contact.kind = tally_core::ObservationKind::NetworkFlow;
    contact.process.executable = None;
    contact.actor.identity = None;
    let activity = ActivityAttribution::from(&contact);
    let context = store
        .activity_identity_context(installation, &activity)
        .await
        .unwrap();
    assert_eq!(context["process"]["status"], "correlated");
    assert_eq!(context["process"]["process"]["executable"], "claude.exe");
    assert_eq!(context["request_actor_inferred"], false);
    assert!(contact.actor.identity.is_none());
    assert!(contact.service.declared_model_id.is_none());
    let mut reused = contact.clone();
    reused.process.unique_id = Some("native-2".into());
    let mut bare_pid = contact.clone();
    bare_pid.process.unique_id = None;
    bare_pid.process.started_at = None;
    let mut prior = contact.clone();
    prior.observed_at = at - Duration::seconds(1);
    let mut other_device = contact.clone();
    other_device.actor.device_key = Some("other".into());
    let mut other_source = contact.clone();
    other_source.connector.instance_id = Uuid::now_v7();
    for isolated in [&reused, &bare_pid, &prior, &other_device, &other_source] {
        assert!(
            store
                .activity_identity_context(installation, &ActivityAttribution::from(isolated))
                .await
                .unwrap()["process"]
                .is_null()
        );
    }
    assert!(
        store
            .activity_identity_context(Uuid::now_v7(), &activity)
            .await
            .unwrap()["process"]
            .is_null()
    );
    let mut conflict = start.clone();
    conflict.observation_id = Uuid::now_v7();
    conflict.process.executable = Some("codex.exe".into());
    store
        .record_identity_observations(&[conflict])
        .await
        .unwrap();
    let context = store
        .activity_identity_context(installation, &activity)
        .await
        .unwrap();
    assert_eq!(context["process"]["status"], "ambiguous");
    assert!(context["process"]["process"].is_null());
    store
        .delete_connector(installation, connector, Utc::now())
        .await
        .unwrap();
    assert!(
        store
            .activity_identity_context(installation, &activity)
            .await
            .unwrap()["process"]
            .is_null()
    );
}
