//! Host identity snapshots share the resolver, without pollable connectors or usage admission.
use chrono::{Duration, Utc};
use tally_core::{
    ActivityAttribution, ConnectorRef, DeviceIdentifierKind, DigestAlgorithm, EvidenceReceipt,
    Observation, ObservationKind,
};
use tally_store_postgres::PostgresStore;
use uuid::Uuid;

#[tokio::test]
#[allow(clippy::too_many_lines)] // One disposable source exercises replacement and historical resolution.
#[ignore = "requires TALLY_DISPOSABLE_POSTGRES_URL pointing to a fresh database"]
async fn complete_source_snapshots_are_atomic_scoped_retractable_and_idempotent() {
    let store = PostgresStore::connect(&std::env::var("TALLY_DISPOSABLE_POSTGRES_URL").unwrap())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let installation = store
        .get_or_create_installation_identity()
        .await
        .unwrap()
        .installation_id;
    let source = Uuid::new_v4();
    let at = Utc::now() - Duration::minutes(10);
    let mut o = Observation::new(
        installation,
        at,
        ConnectorRef {
            instance_id: source,
            connector_type: "host_identity_v1".into(),
            implementation_version: "1".into(),
            source_lineage_id: None,
        },
        ObservationKind::NetworkMapping,
        EvidenceReceipt::RecordDigest {
            algorithm: DigestAlgorithm::Sha256,
            digest: "ab".repeat(32),
        },
    );
    o.actor.device_key = Some("native-device-1".into());
    o.actor.hostname = Some("old-label.example".into());
    o.inventory.device_key_kind = Some(DeviceIdentifierKind::SourceNative);
    o.inventory.snapshot_at = Some(at);
    o.inventory.valid_until = Some(at + Duration::minutes(15));
    assert!(
        store
            .replace_identity_source_snapshot(installation, source, at, std::slice::from_ref(&o))
            .await
            .unwrap()
    );
    assert!(
        !store
            .replace_identity_source_snapshot(installation, source, at, std::slice::from_ref(&o))
            .await
            .unwrap()
    );
    let historical = ActivityAttribution::from(&o);
    let context = store
        .activity_identity_context(installation, &historical)
        .await
        .unwrap();
    assert_eq!(context["device"]["status"], "observed");
    assert_eq!(context["request_actor_inferred"], false);
    assert_eq!(store.list_connector_states().await.unwrap(), []);
    assert_eq!(store.list_governance_findings(10).await.unwrap(), []);
    assert_eq!(
        store
            .activity_identity_context(Uuid::new_v4(), &historical)
            .await
            .unwrap()["device"]["status"],
        "unresolved"
    );

    let later = at + Duration::minutes(1);
    let mut replacement = o.clone();
    replacement.observation_id = Uuid::new_v4();
    replacement.observed_at = later;
    replacement.inventory.snapshot_at = Some(later);
    replacement.actor.hostname = Some("new-label.example".into());
    let mut invalid = replacement.clone();
    invalid.installation_id = Uuid::new_v4();
    // A partially valid snapshot must not insert any new facts or expire old facts.
    assert!(
        store
            .replace_identity_source_snapshot(
                installation,
                source,
                later,
                &[replacement.clone(), invalid]
            )
            .await
            .is_err()
    );
    assert_eq!(
        store
            .activity_identity_context(installation, &ActivityAttribution::from(&replacement))
            .await
            .unwrap()["device"]["hostname"],
        "old-label.example"
    );
    assert!(
        store
            .replace_identity_source_snapshot(
                installation,
                source,
                later,
                std::slice::from_ref(&replacement)
            )
            .await
            .unwrap()
    );
    assert_eq!(
        store
            .activity_identity_context(installation, &ActivityAttribution::from(&replacement))
            .await
            .unwrap()["device"]["hostname"],
        "new-label.example"
    );
    assert!(
        !store
            .replace_identity_source_snapshot(installation, source, at, &[o])
            .await
            .unwrap()
    );
    assert_eq!(
        store
            .activity_identity_context(installation, &historical)
            .await
            .unwrap()["device"]["hostname"],
        "old-label.example"
    );

    // Empty complete snapshot means deletion, including exactly at the replacement boundary.
    let deleted = later + Duration::minutes(1);
    assert!(
        store
            .replace_identity_source_snapshot(installation, source, deleted, &[])
            .await
            .unwrap()
    );
    let mut event = ActivityAttribution::from(&replacement);
    event.observed_at = deleted;
    assert_eq!(
        store
            .activity_identity_context(installation, &event)
            .await
            .unwrap()["device"]["status"],
        "unresolved"
    );
    // Durable state survives reconstruction/restart, and re-enrichment cannot admit usage.
    let restarted = PostgresStore::from_pool(store.pool().clone());
    restarted.process_identity_replay().await.unwrap();
    assert_eq!(
        restarted
            .activity_identity_context(installation, &event)
            .await
            .unwrap()["device"]["status"],
        "unresolved"
    );
    assert_eq!(restarted.list_governance_findings(10).await.unwrap(), []);
}
