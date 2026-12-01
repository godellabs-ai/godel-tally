use serde_json::{Value, json};
use tally_connectors::{
    Cursor, MdmProvider, PseudonymizationKey, VendorImportConfig, import_mdm_json,
};
use tally_core::{ObservationKind, SnapshotCollectionStatus};

fn config() -> VendorImportConfig {
    VendorImportConfig {
        installation_id: uuid::Uuid::from_u128(1),
        connector_instance_id: uuid::Uuid::from_u128(2),
        implementation_version: "test".into(),
        source_lineage_id: None,
        received_at: "2026-10-28T12:00:01Z".parse().unwrap(),
        checkpoint: Cursor("fixture".into()),
        pseudonymization_key: PseudonymizationKey::new(&[7; 32]).unwrap(),
    }
}
fn snapshot() -> Value {
    json!({"provider":"intune","tenant":"tenant-one","observed_at":"2026-10-28T12:00:00Z","devices":[{"id":"device-one","hostname":"shared.example.test","observed_at":"2026-10-01T00:00:00Z","os":"Windows","users":[{"id":"owner-one","label":"Owner One","email":"owner@example.test","role":"assigned_owner"},{"id":"owner-two","label":"Owner Two","email":"owner2@example.test","role":"assigned_owner"}],"software":{"status":"complete","examined":2,"applications":[{"id":"app-one","name":"Cursor","version":"1.0","publisher":"Anysphere","bundle_id":null,"reported_at":null},{"id":"ordinary","name":"Unrelated canary application","version":"1.0","publisher":null,"bundle_id":null,"reported_at":null}]}}]})
}
#[test]
fn installs_are_ai_only_source_scoped_and_not_multiplied_by_owners() {
    let config = config();
    for provider in [
        MdmProvider::Intune,
        MdmProvider::Jamf,
        MdmProvider::Iru,
        MdmProvider::Addigy,
    ] {
        let mut input = snapshot();
        input["provider"] = json!(provider);
        let imported =
            import_mdm_json(&serde_json::to_vec(&input).unwrap(), provider, &config).unwrap();
        let apps = imported
            .batch
            .observations
            .iter()
            .filter(|o| o.kind == ObservationKind::SoftwareInventory)
            .collect::<Vec<_>>();
        assert_eq!(apps.len(), 1);
        let event = apps[0];
        let app = event.software.as_ref().unwrap();
        assert_eq!(app.name, "Grok Build (Cursor)");
        assert!(app.reported_at.is_none());
        assert!(event.actor.identity.is_none());
        assert!(event.inventory.user_role.is_none());
        assert!(!event.service.ai_request);
        assert!(event.service.declared_model_id.is_none());
        assert!(event.process.is_empty());
        assert!(event.agent.key.is_none());
        assert!(event.mcp.is_none());
        assert!(
            !serde_json::to_string(&imported.batch.observations)
                .unwrap()
                .contains("Unrelated canary")
        );
        let inventory = imported
            .batch
            .observations
            .iter()
            .find_map(|o| o.inventory.software_snapshot.as_ref())
            .unwrap();
        assert_eq!(inventory.application_keys, vec![app.key.clone()]);
        let replay =
            import_mdm_json(&serde_json::to_vec(&input).unwrap(), provider, &config).unwrap();
        assert_eq!(
            imported.batch.receipt.canonical_digest,
            replay.batch.receipt.canonical_digest
        );
        input["tenant"] = json!("tenant-two");
        let other =
            import_mdm_json(&serde_json::to_vec(&input).unwrap(), provider, &config).unwrap();
        let other = other
            .batch
            .observations
            .iter()
            .find_map(|o| o.software.as_ref())
            .unwrap();
        assert_ne!(app.key, other.key);
    }
}
#[test]
fn incomplete_and_legacy_inventory_cannot_claim_software_absence() {
    let mut input = snapshot();
    input["devices"][0]
        .as_object_mut()
        .unwrap()
        .remove("software");
    let imported = import_mdm_json(
        &serde_json::to_vec(&input).unwrap(),
        MdmProvider::Intune,
        &config(),
    )
    .unwrap();
    assert_eq!(
        imported
            .batch
            .observations
            .iter()
            .find_map(|o| o.inventory.software_snapshot.as_ref())
            .unwrap()
            .status,
        SnapshotCollectionStatus::NotCollected
    );
    assert!(
        !imported
            .batch
            .observations
            .iter()
            .any(|o| o.software.is_some())
    );
    for status in ["access_denied", "incomplete", "unsupported"] {
        let mut input = snapshot();
        input["devices"][0]["software"]["status"] = json!(status);
        assert!(
            import_mdm_json(
                &serde_json::to_vec(&input).unwrap(),
                MdmProvider::Intune,
                &config()
            )
            .is_err()
        );
        input["devices"][0]["software"]["applications"] = json!([]);
        assert!(
            import_mdm_json(
                &serde_json::to_vec(&input).unwrap(),
                MdmProvider::Intune,
                &config()
            )
            .is_ok()
        );
    }
    input["devices"] = json!([]);
    let empty = import_mdm_json(
        &serde_json::to_vec(&input).unwrap(),
        MdmProvider::Intune,
        &config(),
    )
    .unwrap();
    assert_eq!(empty.batch.observations.len(), 1);
    assert!(
        empty.batch.observations[0]
            .inventory
            .complete_source_snapshot
    );
    assert!(empty.batch.observations[0].actor.device_key.is_none());
}
