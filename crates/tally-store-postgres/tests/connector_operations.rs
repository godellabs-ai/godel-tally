//! Schedule controls and run history against a real disposable PostgreSQL database.
use chrono::{Duration, Utc};
use serde_json::json;
use tally_core::OAuthProvider;
use tally_store_postgres::{
    ConnectorJobMode, ConnectorJobSpec, ConnectorJobStatus, ConnectorRunRecord, ConnectorRunStatus,
    PostgresStore, PostgresStoreError, SealedCredentials,
};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires disposable TALLY_TERMINAL_TEST_POSTGRES_URL ending in tally_terminal_test"]
#[allow(clippy::too_many_lines)]
async fn schedule_controls_preserve_credentials_leases_isolation_and_paged_history() {
    let url = std::env::var("TALLY_TERMINAL_TEST_POSTGRES_URL").unwrap();
    assert!(url.ends_with("/tally_terminal_test"));
    let store = PostgresStore::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let installation = store
        .get_or_create_installation_identity()
        .await
        .unwrap()
        .installation_id;
    let connector = Uuid::now_v7();
    let other = Uuid::now_v7();
    let at = Utc::now();
    for id in [connector, other] {
        store
            .register_connector(
                installation,
                id,
                &tally_connectors::oauth::descriptor(OAuthProvider::Okta),
            )
            .await
            .unwrap();
    }
    let secret = SealedCredentials {
        nonce: vec![1; 12],
        ciphertext: vec![2; 32],
    };
    let spec = ConnectorJobSpec {
        job_id: Uuid::now_v7(),
        connector_instance_id: connector,
        mode: ConnectorJobMode::Scheduled,
        status: ConnectorJobStatus::Enabled,
        schedule_seconds: Some(3600),
        next_run_at: Some(at + Duration::hours(1)),
        config_refs: json!({"kind":"oauth_inventory_v1","provider":"okta"}),
        credentials: Some(secret.clone()),
        updated_at: at,
    };
    store.put_connector_job(&spec).await.unwrap();
    assert!(matches!(
        store
            .set_connector_paused(Uuid::now_v7(), connector, true, at)
            .await,
        Err(PostgresStoreError::ConnectorJobNotFound)
    ));
    sqlx::query(
        "UPDATE connector_jobs SET lease_owner=$2,lease_until=$3 WHERE connector_instance_id=$1",
    )
    .bind(connector)
    .bind(Uuid::now_v7())
    .bind(at + Duration::minutes(1))
    .execute(store.pool())
    .await
    .unwrap();
    assert!(matches!(
        store
            .set_connector_paused(installation, connector, true, at)
            .await,
        Err(PostgresStoreError::ConnectorJobLeased)
    ));
    let at = at + Duration::minutes(2);
    let paused = store
        .set_connector_paused(installation, connector, true, at)
        .await
        .unwrap();
    assert_eq!(paused.status, ConnectorJobStatus::Paused);
    assert!(paused.next_run_at.is_none());
    assert_eq!(
        store
            .connector_job_edit_view(connector)
            .await
            .unwrap()
            .unwrap()
            .credentials,
        Some(secret)
    );
    let enabled = store
        .set_connector_paused(installation, connector, false, at)
        .await
        .unwrap();
    assert_eq!(enabled.status, ConnectorJobStatus::Enabled);
    assert_eq!(
        enabled.next_run_at.unwrap().timestamp_millis(),
        at.timestamp_millis()
    );
    let mut ids = vec![];
    for (index, status) in [
        ConnectorRunStatus::Completed,
        ConnectorRunStatus::Failed,
        ConnectorRunStatus::Duplicate,
    ]
    .into_iter()
    .enumerate()
    {
        let id = Uuid::now_v7();
        ids.push(id);
        store
            .record_connector_run(&ConnectorRunRecord {
                run_id: id,
                connector_instance_id: connector,
                installation_id: installation,
                connector_type: "okta_oauth".into(),
                status,
                started_at: at,
                completed_at: at,
                cursor_before: "private-acquisition-canary".into(),
                cursor_after: "private-acquisition-canary".into(),
                first_source_at: None,
                last_source_at: None,
                records_read: 1,
                accepted: u64::from(index != 1),
                ignored: 0,
                rejected: 0,
                deduplicated: 0,
                batch_id: None,
                error_code: (index == 1).then(|| "permission_denied".into()),
                redaction_digest: "a".repeat(64),
            })
            .await
            .unwrap();
    }
    ids.sort_unstable();
    ids.reverse();
    let first = store
        .connector_run_history(installation, connector, 2, None)
        .await
        .unwrap();
    assert_eq!(first["items"].as_array().unwrap().len(), 2);
    assert_eq!(first["items"][0]["run_id"], ids[0].to_string());
    let cursor = Uuid::parse_str(first["next_cursor"].as_str().unwrap()).unwrap();
    let second = store
        .connector_run_history(installation, connector, 2, Some(cursor))
        .await
        .unwrap();
    assert_eq!(second["items"].as_array().unwrap().len(), 1);
    assert_eq!(second["items"][0]["run_id"], ids[2].to_string());
    assert!(second["next_cursor"].is_null());
    assert!(!first.to_string().contains("private-acquisition-canary"));
    assert!(
        store
            .connector_run_history(installation, other, 2, Some(cursor))
            .await
            .is_err()
    );
    assert!(
        store
            .connector_run_history(Uuid::now_v7(), connector, 2, None)
            .await
            .is_err()
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE entity_id=$1 AND action='connector.schedule.state'",
    )
    .bind(spec.job_id.to_string())
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(count, 2);
    store
        .delete_connector(installation, connector, at)
        .await
        .unwrap();
    store
        .delete_connector(installation, other, at)
        .await
        .unwrap();
}
