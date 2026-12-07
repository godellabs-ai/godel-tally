//! Real PostgreSQL + `ClickHouse` acceptance for the shared MDM admission path.
use super::*;
use serde_json::json;

fn snapshot(
    source: uuid::Uuid,
    at: DateTime<Utc>,
    status: &str,
    apps: &serde_json::Value,
) -> ImportPreviewRequest {
    serde_json::from_value(json!({"adapter":"intune_inventory","connector_instance_id":source,"checkpoint":format!("mdm-v1:{}",at.timestamp_millis()),"data":json!({"provider":"intune","tenant":"tenant-one","observed_at":at,"devices":[{"id":"device-one","hostname":"mdm-laptop","os":"Windows","observed_at":null,"users":[{"id":"owner-one","email":"owner@example.test","label":"Device owner","role":"associated_user"}],"software":{"status":status,"examined":apps.as_array().unwrap().len(),"applications":apps}}]}).to_string()})).unwrap()
}
fn apps(version: &str) -> serde_json::Value {
    json!([{"id":"cursor-id","name":"Cursor","version":version,"publisher":"Anysphere","bundle_id":null,"reported_at":null}])
}
async fn admit(state: &AppState, request: ImportPreviewRequest) -> Vec<Observation> {
    let identity = state
        .postgres
        .get_or_create_installation_identity()
        .await
        .unwrap();
    let (_, normalized) = normalize_import(&request, &identity).unwrap();
    let Json(preview) = preview_import(axum::extract::State(state.clone()), Json(request.clone()))
        .await
        .unwrap();
    let Json(receipt) = commit_import(
        axum::extract::State(state.clone()),
        Json(ImportCommitRequest {
            preview: request,
            confirm_canonical_digest: preview.canonical_digest,
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        receipt.findings_updated, 0,
        "installations cannot become usage findings"
    );
    assert!(!receipt.content_retained);
    normalized.batch.observations
}

#[tokio::test]
#[ignore = "requires fresh disposable TALLY_P0_UPGRADE_TEST_POSTGRES_URL ending in tally_enhancements_upgrade"]
async fn software_migration_preserves_alpha4_inventory() {
    let url = std::env::var("TALLY_P0_UPGRADE_TEST_POSTGRES_URL").unwrap();
    assert!(
        url::Url::parse(&url)
            .unwrap()
            .path()
            .ends_with("/tally_enhancements_upgrade")
    );
    let store = PostgresStore::connect(&url).await.unwrap();
    let mut previous = sqlx::migrate!("../../migrations/postgres");
    previous
        .migrations
        .to_mut()
        .retain(|migration| migration.version <= 19);
    previous.run(store.pool()).await.unwrap();
    let identity = store.get_or_create_installation_identity().await.unwrap();
    let source = uuid::Uuid::new_v4();
    let request = snapshot(source, Utc::now(), "complete", &json!([]));
    let (descriptor, mut normalized) = normalize_import(&request, &identity).unwrap();
    normalized
        .batch
        .observations
        .retain(|o| o.actor.device_key.is_some());
    for o in &mut normalized.batch.observations {
        o.schema_version = "1.0.0-alpha.4".into();
        o.inventory.software_snapshot = None;
    }
    store
        .register_connector_named(identity.installation_id, source, &descriptor, None)
        .await
        .unwrap();
    store
        .record_identity_observations(&normalized.batch.observations)
        .await
        .unwrap();
    let event = &normalized.batch.observations[0];
    let old_json = serde_json::to_string(event).unwrap();
    assert!(!old_json.contains("software"));
    let restored: Observation = serde_json::from_str(&old_json).unwrap();
    let attribution = tally_core::ActivityAttribution::from(&restored);
    let before = store
        .activity_identity_context(identity.installation_id, &attribution)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let after = store
        .activity_identity_context(identity.installation_id, &attribution)
        .await
        .unwrap();
    assert!(before["device"]["device_id"].is_string());
    assert_eq!(before["device"]["device_id"], after["device"]["device_id"]);
    let coverage = store
        .software_coverage(identity.installation_id)
        .await
        .unwrap();
    assert_eq!(coverage.len(), 1);
    assert_eq!(coverage[0].not_collected, 1);
    assert_eq!(coverage[0].complete, 0);
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL and ClickHouse via TALLY_DISPOSABLE_POSTGRES_URL, TALLY_TEST_CLICKHOUSE_URL and TALLY_SOFTWARE_TEST_CLICKHOUSE_DATABASE (starting tally_enhancements_test)"]
#[allow(clippy::too_many_lines)]
async fn software_inventory_durable_admission_lifecycle_and_api() {
    let store = Arc::new(
        PostgresStore::connect(&std::env::var("TALLY_DISPOSABLE_POSTGRES_URL").unwrap())
            .await
            .unwrap(),
    );
    store.migrate().await.unwrap();
    let identity = store.get_or_create_installation_identity().await.unwrap();
    let installation = identity.installation_id;
    let state = state_from_store(
        store.clone(),
        SecretCipher::from_hex(&"11".repeat(32)).unwrap(),
    )
    .await
    .unwrap();
    let url = std::env::var("TALLY_TEST_CLICKHOUSE_URL").unwrap();
    let database = std::env::var("TALLY_SOFTWARE_TEST_CLICKHOUSE_DATABASE").unwrap();
    assert!(database.starts_with("tally_enhancements_test"));
    let state = estate::with_clickhouse(state, &url, &database, 90, true)
        .await
        .unwrap();
    let source = uuid::Uuid::new_v4();
    let at = Utc::now() - chrono::Duration::hours(2);
    let request = snapshot(source, at, "complete", &apps("1.0"));
    let rows = admit(&state, request.clone()).await;
    let app = rows.iter().find(|o| o.software.is_some()).unwrap().clone();
    let now = Utc::now() + chrono::Duration::seconds(1);
    assert_eq!(
        store.software_context(&app, now).await.unwrap().state,
        "reported_installed"
    );
    let before = state.observations.observation_count().await.unwrap();
    admit(&state, request.clone()).await;
    assert_eq!(
        state.observations.observation_count().await.unwrap(),
        before
    );
    let activity = state
        .observations
        .activity(installation, None, 0, now.timestamp_millis())
        .await
        .unwrap();
    assert_eq!(activity.requests, 0);
    // A recent failed attempt does not freshen an old successful software dataset. History
    // maintenance must retain that last complete set while discarding superseded old snapshots.
    let aged = uuid::Uuid::new_v4();
    admit(
        &state,
        snapshot(
            aged,
            at - chrono::Duration::days(30),
            "complete",
            &apps("1.0"),
        ),
    )
    .await;
    let old = admit(
        &state,
        snapshot(
            aged,
            at - chrono::Duration::days(29),
            "complete",
            &apps("2.0"),
        ),
    )
    .await;
    let old = old.iter().find(|o| o.software.is_some()).unwrap();
    admit(&state, snapshot(aged, at, "access_denied", &json!([]))).await;
    store
        .maintain_identity_history(installation, 7, 90)
        .await
        .unwrap();
    assert_eq!(
        store.software_context(old, Utc::now()).await.unwrap().state,
        "stale"
    );
    assert_eq!(
        store
            .software_coverage(installation)
            .await
            .unwrap()
            .iter()
            .find(|c| c.connector_instance_id == aged)
            .unwrap()
            .stale,
        1
    );
    let kept = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM software_inventory_snapshots WHERE connector_instance_id=$1",
    )
    .bind(aged)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(
        kept, 2,
        "retain latest attempt and latest complete membership"
    );
    let context = store
        .activity_identity_context(installation, &tally_core::ActivityAttribution::from(&app))
        .await
        .unwrap();
    assert!(context["device"]["device_id"].is_string());
    assert_eq!(context["request_actor_inferred"], false);
    assert!(app.actor.identity.is_none());
    assert!(
        context["related_users"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["role"] == "associated_user")
    );

    // A newer permission failure does not remove previously observed installations.
    admit(
        &state,
        snapshot(
            source,
            at + chrono::Duration::minutes(10),
            "access_denied",
            &json!([]),
        ),
    )
    .await;
    let context = store.software_context(&app, Utc::now()).await.unwrap();
    assert_eq!(context.state, "reported_installed");
    assert_eq!(context.collection_status, "access_denied");
    let coverage = store.software_coverage(installation).await.unwrap();
    assert_eq!(
        coverage
            .iter()
            .find(|c| c.connector_instance_id == source)
            .unwrap()
            .access_denied,
        1
    );

    // Failed durable append must not publish a complete-empty membership or device retraction.
    let mut unavailable = state.clone();
    unavailable.observations = Arc::new(
        ObservationBuffer::persistent("http://127.0.0.1:9", &database, installation, 90).unwrap(),
    );
    let empty = snapshot(
        source,
        at + chrono::Duration::minutes(20),
        "complete",
        &json!([]),
    );
    let (_, normalized) = normalize_import(&empty, &identity).unwrap();
    assert!(
        estate::append_ai(
            &unavailable,
            &normalized.batch.observations,
            &normalized.batch.receipt.canonical_digest
        )
        .await
        .is_err()
    );
    assert_eq!(
        store
            .software_context(&app, Utc::now())
            .await
            .unwrap()
            .state,
        "reported_installed"
    );
    admit(&state, empty).await;
    assert_eq!(
        store
            .software_context(&app, Utc::now())
            .await
            .unwrap()
            .state,
        "no_longer_reported"
    );
    admit(&state, request).await;
    assert_eq!(
        store
            .software_context(&app, Utc::now())
            .await
            .unwrap()
            .state,
        "no_longer_reported",
        "old replay cannot replace newer membership"
    );

    let upgraded = admit(
        &state,
        snapshot(
            source,
            at + chrono::Duration::minutes(30),
            "complete",
            &apps("2.0"),
        ),
    )
    .await;
    let upgraded = upgraded.iter().find(|o| o.software.is_some()).unwrap();
    assert_ne!(
        app.software.as_ref().unwrap().key,
        upgraded.software.as_ref().unwrap().key
    );
    assert_eq!(
        store
            .software_context(upgraded, Utc::now())
            .await
            .unwrap()
            .state,
        "reported_installed"
    );
    let foreign = uuid::Uuid::new_v4();
    let independent = admit(
        &state,
        snapshot(
            foreign,
            at + chrono::Duration::minutes(35),
            "complete",
            &apps("2.0"),
        ),
    )
    .await;
    let independent = independent.iter().find(|o| o.software.is_some()).unwrap();
    assert_eq!(
        store
            .software_context(independent, Utc::now() + chrono::Duration::days(8))
            .await
            .unwrap()
            .state,
        "stale"
    );
    let mut schedule = tally_store_postgres::ConnectorJobSpec {
        job_id: uuid::Uuid::new_v4(),
        connector_instance_id: foreign,
        mode: tally_store_postgres::ConnectorJobMode::Scheduled,
        status: tally_store_postgres::ConnectorJobStatus::Paused,
        schedule_seconds: Some(3600),
        next_run_at: None,
        config_refs: json!({"kind":"mdm_v1"}),
        credentials: None,
        updated_at: Utc::now(),
    };
    store.put_connector_job(&schedule).await.unwrap();
    assert_eq!(
        store
            .software_context(independent, Utc::now())
            .await
            .unwrap()
            .state,
        "source_disabled"
    );
    schedule.status = tally_store_postgres::ConnectorJobStatus::Enabled;
    schedule.next_run_at = Some(Utc::now());
    store.put_connector_job(&schedule).await.unwrap();
    let mut missing = snapshot(
        source,
        at + chrono::Duration::minutes(40),
        "complete",
        &json!([]),
    );
    let mut data: serde_json::Value = serde_json::from_str(&missing.data).unwrap();
    data["devices"] = json!([]);
    missing.data = data.to_string();
    admit(&state, missing).await;
    assert_eq!(
        store
            .software_context(upgraded, Utc::now())
            .await
            .unwrap()
            .state,
        "device_no_longer_reported"
    );
    assert_eq!(
        store
            .software_context(independent, Utc::now())
            .await
            .unwrap()
            .state,
        "reported_installed"
    );
    let mut wrong_installation = independent.clone();
    wrong_installation.installation_id = uuid::Uuid::new_v4();
    assert_eq!(
        store
            .software_context(&wrong_installation, Utc::now())
            .await
            .unwrap()
            .state,
        "source_deleted"
    );

    // Read through a new state and persistent buffer, not an in-memory test adapter.
    let restarted = state_from_store(
        store.clone(),
        SecretCipher::from_hex(&"11".repeat(32)).unwrap(),
    )
    .await
    .unwrap();
    let restarted = estate::with_clickhouse(restarted, &url, &database, 90, false)
        .await
        .unwrap();
    let query = serde_json::from_value(
        json!({"kind":"software_inventory","include_identity":true,"page_size":200}),
    )
    .unwrap();
    let Json(response) =
        event_stream::event_stream(axum::extract::State(restarted.clone()), Query(query))
            .await
            .unwrap();
    let response = serde_json::to_value(response).unwrap();
    assert!(
        response["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["observation_id"] == json!(upgraded.observation_id))
    );
    assert_eq!(
        response["software_states"][upgraded.observation_id.to_string()]["state"],
        "device_no_longer_reported"
    );
    assert_eq!(response["findings"], json!([]));
    let Json(queue) = event_stream::event_stream(
        axum::extract::State(restarted.clone()),
        Query(
            serde_json::from_value(
                json!({"kind":"software_inventory","status":"authorization_queue"}),
            )
            .unwrap(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        serde_json::to_value(queue).unwrap()["total"],
        0,
        "installation evidence cannot create unsupported review tasks"
    );
    let records = restarted.observations.estate(2000, None).await.unwrap();
    assert!(
        records
            .iter()
            .any(|r| r.detail.kind == "software" && r.detail.name == "Grok Build (Cursor)")
    );
    assert!(!records.iter().any(|r| r.detail.kind == "agent"));
    let estate = crate::estate::read_inventory(&restarted, Some(2000), None)
        .await
        .unwrap();
    assert!(
        estate["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["detail"]["kind"] == "software"
                && r["software_context"]["state"] == "device_no_longer_reported")
    );
    // Estate membership must remain resolvable after the immutable event ages out of the log.
    restarted
        .observations
        .delete_sample_records(&[upgraded.observation_id], &[])
        .await
        .unwrap();
    assert!(
        restarted
            .observations
            .get_observation(upgraded.observation_id)
            .await
            .unwrap()
            .is_none()
    );
    let after_retention = crate::estate::read_inventory(&restarted, Some(2000), None)
        .await
        .unwrap();
    assert!(after_retention["records"].as_array().unwrap().iter().any(
        |r| r["detail"]["observation_id"] == json!(upgraded.observation_id)
            && r["detail"]["kind"] == "software"
            && r["software_context"]["state"] == "device_no_longer_reported"
    ));
    // Updating the identification catalog can remove a match without proving software absence.
    let changed = snapshot(
        foreign,
        at + chrono::Duration::minutes(45),
        "complete",
        &json!([]),
    );
    let (_, mut changed) = normalize_import(&changed, &identity).unwrap();
    for o in &mut changed.batch.observations {
        if let Some(snapshot) = &mut o.inventory.software_snapshot {
            snapshot.signature_version = "future-fixture".into();
        }
    }
    let changed = tally_connectors::ObservationBatch::build(
        changed.batch.observations,
        tally_connectors::Cursor("signature-change-fixture".into()),
    )
    .unwrap();
    estate::append_ai(
        &restarted,
        &changed.observations,
        &changed.receipt.canonical_digest,
    )
    .await
    .unwrap();
    assert_eq!(
        store
            .software_context(independent, Utc::now())
            .await
            .unwrap()
            .state,
        "identification_changed"
    );
    store
        .delete_connector(installation, foreign, Utc::now())
        .await
        .unwrap();
    assert_eq!(
        store
            .software_context(independent, Utc::now())
            .await
            .unwrap()
            .state,
        "source_deleted"
    );
    store
        .delete_data(&["inventory".into()], None)
        .await
        .unwrap();
    assert!(
        store
            .software_coverage(installation)
            .await
            .unwrap()
            .is_empty()
    );
}
