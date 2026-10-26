//! Cross-connector configuration evidence, exercised against a fresh disposable database.
use chrono::{Duration, Utc};
use serde_json::Value;
use tally_core::{
    ActivityAttribution, CloudProvider, ConnectorRef, DigestAlgorithm, EvidenceReceipt,
    IdentityAuthority, IdentityObservation, IdentityRole, Observation, ObservationKind,
};
use tally_store_postgres::PostgresStore;
use uuid::Uuid;

fn principal(name: &str) -> IdentityObservation {
    IdentityObservation {
        subject_key: name.into(),
        email: Some(format!("{name}@example.test")),
        source_subject: Some(name.into()),
        source_subject_kind: None,
        authority: Some(IdentityAuthority::CloudIam),
        directory_key: None,
        application_key: Some("account-a".into()),
        display_label: None,
    }
}
async fn resource(store: &PostgresStore, o: &Observation) -> Value {
    let result = store
        .activity_identity_context(o.installation_id, &ActivityAttribution::from(o))
        .await
        .unwrap();
    assert_eq!(result["request_actor_inferred"], false);
    result["resource"].clone()
}
fn later(o: &Observation, minutes: i64) -> Observation {
    let mut copy = o.clone();
    copy.observation_id = Uuid::now_v7();
    copy.observed_at += Duration::minutes(minutes);
    copy
}

#[tokio::test]
#[ignore = "requires TALLY_DISPOSABLE_POSTGRES_URL pointing to a fresh database"]
#[allow(clippy::too_many_lines)] // A disposable database verifies the full lifecycle and query boundaries.
async fn resource_associations_cross_connectors_without_inventing_request_actors() {
    let url = std::env::var("TALLY_DISPOSABLE_POSTGRES_URL").expect("disposable database URL");
    let store = PostgresStore::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let installation = store
        .get_or_create_installation_identity()
        .await
        .unwrap()
        .installation_id;
    let source = Uuid::now_v7();
    let target = Uuid::now_v7();
    let conflicting = Uuid::now_v7();
    for id in [source, target, conflicting] {
        store
            .register_connector(
                installation,
                id,
                &tally_connectors::microsoft_defender_edr_api_descriptor(),
            )
            .await
            .unwrap();
    }
    let at = Utc::now() - Duration::hours(2);
    let mut configured = Observation::new(
        installation,
        at,
        ConnectorRef {
            instance_id: source,
            connector_type: "cloud_inventory_test".into(),
            implementation_version: "test".into(),
            source_lineage_id: None,
        },
        ObservationKind::CloudResource,
        EvidenceReceipt::RecordDigest {
            algorithm: DigestAlgorithm::Sha256,
            digest: "a".repeat(64),
        },
    );
    configured.cloud.provider = Some(CloudProvider::Aws);
    configured.cloud.account_key = Some("account-a".into());
    configured.cloud.resource_key = Some("native-resource-a".into());
    configured.actor.identity = Some(principal("runtime-role"));
    configured.inventory.user_role = Some(IdentityRole::CloudPrincipal);
    let mut event = later(&configured, 1);
    event.connector.instance_id = target;
    event.kind = ObservationKind::CloudUsage;
    event.actor.identity = None;
    event.inventory.user_role = None;
    assert_eq!(resource(&store, &event).await["status"], "unresolved");
    // Evidence may arrive after its event; resolution uses observation time, not arrival order.
    store
        .record_identity_observations(&[configured.clone()])
        .await
        .unwrap();
    let resolved = resource(&store, &event).await;
    assert_eq!(resolved["status"], "correlated");
    assert_eq!(
        resolved["candidates"][0]["identity"]["source_subject"],
        "runtime-role"
    );
    assert_eq!(
        resolved["candidates"][0]["connector_instance_id"],
        source.to_string()
    );
    assert_eq!(
        resolved["candidates"][0]["observation_id"],
        configured.observation_id.to_string()
    );
    assert!(event.actor.identity.is_none());
    sqlx::query("INSERT INTO connector_jobs(job_id,connector_instance_id,mode,status) VALUES($1,$2,'one_shot','paused')")
        .bind(Uuid::now_v7()).bind(source).execute(store.pool()).await.unwrap();
    assert_eq!(resource(&store, &event).await["status"], "unresolved");
    sqlx::query("DELETE FROM connector_jobs WHERE connector_instance_id=$1")
        .bind(source)
        .execute(store.pool())
        .await
        .unwrap();
    // Original actors are retained even when another connector knows a configured role.
    let mut actor_event = event.clone();
    actor_event.actor.identity = Some(principal("requester"));
    assert_eq!(resource(&store, &actor_event).await["status"], "correlated");
    assert_eq!(
        actor_event
            .actor
            .identity
            .unwrap()
            .source_subject
            .as_deref(),
        Some("requester")
    );
    for variant in 0..5 {
        let mut wrong = event.clone();
        match variant {
            0 => wrong.installation_id = Uuid::now_v7(),
            1 => wrong.cloud.account_key = Some("other-account".into()),
            2 => wrong.cloud.provider = Some(CloudProvider::Gcp),
            3 => wrong.cloud.resource_key = Some("other-resource".into()),
            _ => wrong.observed_at = at - Duration::seconds(1),
        }
        assert_eq!(resource(&store, &wrong).await["status"], "unresolved");
    }
    let mut domain_only = event.clone();
    domain_only.cloud.resource_key = None;
    assert!(resource(&store, &domain_only).await.is_null());
    assert_eq!(
        resource(&store, &later(&event, 7 * 24 * 60)).await["status"],
        "unresolved"
    );
    // New empty inventory removes this source's claim; future data cannot alter earlier history.
    let mut empty = later(&configured, 2);
    empty.actor.identity = None;
    store
        .record_identity_observations(&[empty.clone()])
        .await
        .unwrap();
    assert_eq!(
        resource(&store, &later(&event, 3)).await["status"],
        "unresolved"
    );
    assert_eq!(resource(&store, &event).await["status"], "correlated");
    // A later arrival of an older fact must not restore the removed assignment.
    store
        .record_identity_observations(&[later(&configured, 1)])
        .await
        .unwrap();
    assert_eq!(
        resource(&store, &later(&event, 3)).await["status"],
        "unresolved"
    );
    let fresh = later(&configured, 4);
    let mut conflict = fresh.clone();
    conflict.connector.instance_id = conflicting;
    conflict.observation_id = Uuid::now_v7();
    conflict.actor.identity = Some(principal("different-role"));
    store
        .record_identity_observations(&[fresh.clone(), conflict])
        .await
        .unwrap();
    assert_eq!(
        resource(&store, &later(&event, 5)).await["status"],
        "ambiguous"
    );
    sqlx::query("DELETE FROM connector_states WHERE connector_instance_id=$1")
        .bind(conflicting)
        .execute(store.pool())
        .await
        .unwrap();
    assert_eq!(
        resource(&store, &later(&event, 5)).await["status"],
        "correlated"
    );
    let mut retired = later(&fresh, 2);
    retired.inventory.retired = true;
    store
        .record_identity_observations(&[retired])
        .await
        .unwrap();
    assert_eq!(
        resource(&store, &later(&event, 7)).await["status"],
        "unresolved"
    );
    // Runtime users on the same resource cannot become actors of other requests.
    let mut runtime = later(&event, 10);
    runtime.actor.identity = Some(principal("runtime-user"));
    runtime.inventory.user_role = Some(IdentityRole::RequestActor);
    store
        .record_identity_observations(&[runtime])
        .await
        .unwrap();
    assert_eq!(
        resource(&store, &later(&event, 11)).await["status"],
        "unresolved"
    );

    // A scoped SaaS agent can use its creator from another connector, regardless of label changes.
    let directory = Uuid::now_v7();
    let directory_user = Uuid::now_v7();
    sqlx::query("INSERT INTO tally_directory_connections(installation_id,id,name) VALUES($1,$2,'Employee directory')")
        .bind(installation).bind(directory).execute(store.pool()).await.unwrap();
    sqlx::query("INSERT INTO tally_directory_resources(installation_id,connection_id,id,kind,name,document) VALUES($1,$2,$3,'User','runtime-role@example.test',$4)")
        .bind(installation).bind(directory).bind(directory_user).bind(serde_json::json!({"active":true,"displayName":"Configured owner","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Engineering"}})).execute(store.pool()).await.unwrap();
    sqlx::query("INSERT INTO tally_directory_user_aliases(installation_id,connection_id,user_id,alias) VALUES($1,$2,$3,'runtime-role@example.test')")
        .bind(installation).bind(directory).bind(directory_user).execute(store.pool()).await.unwrap();
    let mut saas = later(&configured, 20);
    saas.cloud = tally_core::CloudObservation::default();
    saas.kind = ObservationKind::SaasCapability;
    saas.agent.platform = Some("servicenow".into());
    saas.agent.key = Some("origin-scoped-native-agent".into());
    saas.agent.name = Some("Code review".into());
    saas.saas.tenant_key = Some("saas-tenant".into());
    saas.inventory.user_role = Some(IdentityRole::Creator);
    store
        .record_identity_observations(&[saas.clone()])
        .await
        .unwrap();
    let mut saas_event = later(&saas, 1);
    saas_event.connector.instance_id = target;
    saas_event.agent.name = Some("Renamed agent".into());
    saas_event.actor.identity = None;
    assert_eq!(resource(&store, &saas_event).await["status"], "correlated");
    assert_eq!(
        resource(&store, &saas_event).await["candidates"][0]["directory"]["profile"]["department"],
        "Engineering"
    );
    assert_eq!(
        resource(&store, &saas_event).await["candidates"][0]["role"],
        "creator"
    );
    saas_event.saas.tenant_key = Some("different-tenant".into());
    assert_eq!(resource(&store, &saas_event).await["status"], "unresolved");
    saas_event.saas = saas.saas.clone();
    saas_event.agent.key = None;
    assert!(resource(&store, &saas_event).await.is_null());
    // The exact tenant/application fallback also works when neither source has an agent ID.
    let mut app = later(&saas, 5);
    app.agent.key = None;
    app.saas.application_key = Some("native-application".into());
    store
        .record_identity_observations(&[app.clone()])
        .await
        .unwrap();
    let mut app_event = later(&app, 1);
    app_event.actor.identity = None;
    app_event.connector.instance_id = target;
    assert_eq!(resource(&store, &app_event).await["status"], "correlated");
    let mut duplicate = app.clone();
    duplicate.observation_id = Uuid::now_v7();
    duplicate.connector.instance_id = target;
    store
        .record_identity_observations(&[duplicate.clone()])
        .await
        .unwrap();
    assert_eq!(resource(&store, &app_event).await["status"], "correlated");
    assert_eq!(
        resource(&store, &app_event).await["candidates"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    // Contradictory snapshots at the same timestamp must not arbitrarily choose an assignment.
    let mut tie = app.clone();
    tie.observation_id = Uuid::now_v7();
    tie.inventory.retired = true;
    store.record_identity_observations(&[tie]).await.unwrap();
    assert_eq!(resource(&store, &app_event).await["status"], "ambiguous");
    // A newer explicit expiry supersedes both tied claims, even if the old fact was unexpired.
    let mut expiring = later(&app, 2);
    expiring.inventory.valid_until = Some(expiring.observed_at + Duration::minutes(1));
    let mut expired_copy = expiring.clone();
    expired_copy.connector.instance_id = target;
    expired_copy.observation_id = Uuid::now_v7();
    store
        .record_identity_observations(&[expiring, expired_copy])
        .await
        .unwrap();
    assert_eq!(
        resource(&store, &later(&app_event, 3)).await["status"],
        "unresolved"
    );
    // Legacy activity still deserializes without resource keys; it cannot join by a name alone.
    let mut legacy = serde_json::to_value(ActivityAttribution::from(&configured)).unwrap();
    legacy.as_object_mut().unwrap().remove("cloud");
    legacy.as_object_mut().unwrap().remove("saas");
    let legacy = serde_json::from_value::<ActivityAttribution>(legacy).unwrap();
    assert!(
        store
            .activity_identity_context(installation, &legacy)
            .await
            .unwrap()["resource"]
            .is_null()
    );
    store
        .delete_data(&["inventory".into()], None)
        .await
        .unwrap();
    assert_eq!(resource(&store, &saas).await["status"], "unresolved");
}
