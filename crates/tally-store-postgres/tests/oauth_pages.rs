//! Real PostgreSQL page admission, membership activation, restart and isolation.
use chrono::{Duration, Utc};
use tally_connectors::{
    Cursor, PseudonymizationKey, VendorImportConfig,
    oauth::{
        self, CollectedDataset, Collection, PagedCollection, ScopePage, SourceApplication,
        SourceRecord,
    },
};
use tally_core::{
    OAuthDataset as Dataset, OAuthEvidence, OAuthProvider, OAuthScopeRole, Observation,
    SnapshotCollectionStatus as Status, SnapshotRunStatus,
};
use tally_store_postgres::PostgresStore;
use uuid::Uuid;

fn app(id: usize) -> SourceRecord {
    SourceRecord::Application {
        app: SourceApplication {
            id: format!("app{id}"),
            client_id: Some(format!("client{id}")),
            protocol: Some(tally_core::ApplicationProtocol::OpenIdConnect),
            name: "ChatGPT".into(),
            publisher: None,
            enabled: Some(true),
            domains: vec![],
        },
    }
}
fn dataset(records: Vec<SourceRecord>) -> CollectedDataset {
    CollectedDataset {
        dataset: Dataset::ApplicationRegistrations,
        scope_id: "tenant".into(),
        status: Status::Complete,
        examined: u32::try_from(records.len()).unwrap(),
        records,
        window_start: None,
        window_end: None,
    }
}
fn normalize(input: &PagedCollection, config: &VendorImportConfig) -> Vec<Observation> {
    oauth::import_json(
        &serde_json::to_vec(input).unwrap(),
        OAuthProvider::Okta,
        config,
    )
    .unwrap()
    .batch
    .observations
}
fn digests(rows: &[Observation]) -> (String, String) {
    let run = rows
        .iter()
        .find_map(|o| match &o.oauth.as_ref()?.evidence {
            OAuthEvidence::CollectionProgress(p) => Some(p.digest.clone()),
            _ => None,
        })
        .unwrap();
    let page = rows
        .iter()
        .find_map(|o| match &o.oauth.as_ref()?.evidence {
            OAuthEvidence::SnapshotPage(p) => Some(p.digest.clone()),
            _ => None,
        })
        .unwrap();
    (run, page)
}

#[tokio::test]
#[ignore = "requires disposable TALLY_OAUTH_PAGES_TEST_POSTGRES_URL ending in tally_oauth_pages_test"]
#[allow(clippy::too_many_lines)]
async fn paged_membership_is_atomic_per_scope_replay_safe_and_bounded() {
    let url = std::env::var("TALLY_OAUTH_PAGES_TEST_POSTGRES_URL").unwrap();
    assert!(url.ends_with("/tally_oauth_pages_test"));
    let store = PostgresStore::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let identity = store.get_or_create_installation_identity().await.unwrap();
    let installation = identity.installation_id;
    let connector = Uuid::now_v7();
    store
        .register_connector(
            installation,
            connector,
            &oauth::descriptor(OAuthProvider::Okta),
        )
        .await
        .unwrap();
    let at = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap()
        - Duration::hours(1);
    let config = VendorImportConfig {
        installation_id: installation,
        connector_instance_id: connector,
        implementation_version: "test".into(),
        source_lineage_id: Some("paged-fixture".into()),
        received_at: Utc::now(),
        checkpoint: Cursor("fixture".into()),
        pseudonymization_key: PseudonymizationKey::new(identity.pseudonymization_key()).unwrap(),
    };
    let initial = PagedCollection::single(Collection {
        provider: OAuthProvider::Okta,
        tenant_id: "https://fixture.okta.com".into(),
        observed_at: at,
        datasets: vec![dataset(vec![app(9999)])],
    });
    let initial_rows = normalize(&initial, &config);
    store
        .record_identity_observations(&initial_rows)
        .await
        .unwrap();
    let old = initial_rows
        .iter()
        .find_map(|o| o.oauth.as_ref().filter(|p| p.entity_key.is_some()))
        .unwrap();
    assert_eq!(
        store
            .oauth_context(installation, connector, old, Utc::now())
            .await
            .unwrap()
            .state,
        "reported_present"
    );
    let mut run = PagedCollection {
        provider: initial.provider,
        tenant_id: initial.tenant_id.clone(),
        observed_at: at + Duration::minutes(1),
        run_id: Uuid::now_v7(),
        sequence: 0,
        previous_digest: None,
        status: SnapshotRunStatus::Running,
        completed_traversals: vec![],
        pages: vec![ScopePage {
            scope_role: OAuthScopeRole::Tenant,
            page_number: 0,
            source_page_key: tally_core::snapshot_digest(&"page-0").unwrap(),
            previous_digest: None,
            final_page: false,
            collection: dataset((0..500).map(app).collect()),
        }],
    };
    let first = normalize(&run, &config);
    store.record_identity_observations(&first).await.unwrap();
    store.record_identity_observations(&first).await.unwrap();
    let mut forged = first.clone();
    let application = forged
        .iter_mut()
        .find_map(|o| o.oauth.as_mut().and_then(|p| p.application.as_mut()))
        .unwrap();
    application.name = "Tampered application".into();
    assert!(store.record_identity_observations(&forged).await.is_err());

    let pending = first
        .iter()
        .find_map(|o| o.oauth.as_ref().filter(|p| p.entity_key.is_some()))
        .unwrap();
    assert_eq!(
        store
            .oauth_context(installation, connector, pending, Utc::now())
            .await
            .unwrap()
            .state,
        "collection_in_progress"
    );
    let old_context = store
        .oauth_context(installation, connector, old, Utc::now())
        .await
        .unwrap();
    assert_eq!(old_context.state, "reported_present");
    assert_eq!(old_context.collection_status, "collecting");
    assert_eq!(old_context.matched, 500);
    let coverage = store.oauth_coverage(installation).await.unwrap();
    let row = coverage
        .iter()
        .find(|c| c.connector_instance_id == connector)
        .unwrap();
    assert_eq!(row.collecting, 1);
    assert_eq!(row.pages, 1);
    // Reject out-of-order and conflicting retries without publishing their inventory.
    let mut conflict = run.clone();
    conflict.pages[0].collection.records[0] = app(5000);
    let mut changed = run.clone();
    if let SourceRecord::Application { app } = &mut changed.pages[0].collection.records[0] {
        app.enabled = Some(false);
    }
    assert!(
        store
            .oauth_member_conflicts(&normalize(&changed, &config))
            .await
            .unwrap()
    );
    assert!(!store.oauth_member_conflicts(&first).await.unwrap());
    assert!(
        store
            .record_identity_observations(&normalize(&conflict, &config))
            .await
            .is_err()
    );
    let (previous, page_digest) = digests(&first);
    assert!(
        store
            .oauth_run_resumable(installation, connector, run.run_id, 1, Some(&previous))
            .await
            .unwrap()
    );
    assert!(
        !store
            .oauth_run_resumable(installation, connector, run.run_id, 2, Some(&previous))
            .await
            .unwrap()
    );
    assert!(
        !store
            .oauth_run_resumable(installation, connector, Uuid::now_v7(), 1, Some(&previous))
            .await
            .unwrap()
    );
    run.sequence = 1;
    run.previous_digest = Some(previous);
    run.pages[0].page_number = 2;
    run.pages[0].previous_digest = Some(page_digest.clone());
    run.pages[0].source_page_key = tally_core::snapshot_digest(&"page-1").unwrap();
    assert!(
        store
            .record_identity_observations(&normalize(&run, &config))
            .await
            .is_err()
    );
    run.pages[0].page_number = 1;
    run.pages[0].collection = dataset((500..1000).map(app).collect());
    let second = normalize(&run, &config);
    store.record_identity_observations(&second).await.unwrap();
    let (previous, page_digest) = digests(&second);
    run.sequence = 2;
    run.previous_digest = Some(previous);
    run.pages[0].page_number = 2;
    run.pages[0].previous_digest = Some(page_digest);
    run.pages[0].source_page_key = tally_core::snapshot_digest(&"page-2").unwrap();
    run.pages[0].collection = dataset(vec![app(1000)]);
    run.pages[0].final_page = true;
    run.status = SnapshotRunStatus::Complete;
    let final_rows = normalize(&run, &config);
    store
        .record_identity_observations(&final_rows)
        .await
        .unwrap();
    let reconnected = PostgresStore::connect(&url).await.unwrap();
    reconnected
        .record_identity_observations(&first)
        .await
        .unwrap();
    reconnected
        .record_identity_observations(&final_rows)
        .await
        .unwrap();
    let current = reconnected
        .oauth_context(installation, connector, pending, Utc::now())
        .await
        .unwrap();
    assert_eq!(current.state, "reported_present");
    assert_eq!(current.pages, 3);
    assert_eq!(current.matched, 1001);
    assert_eq!(
        reconnected
            .oauth_context(installation, connector, old, Utc::now())
            .await
            .unwrap()
            .state,
        "no_longer_reported"
    );
    let members:i64=sqlx::query_scalar("SELECT count(*) FROM oauth_inventory_members WHERE connector_instance_id=$1 AND observed_at=$2").bind(connector).bind(run.observed_at).fetch_one(store.pool()).await.unwrap();
    assert_eq!(members, 1001);
    let mut failed = run.clone();
    failed.run_id = Uuid::now_v7();
    failed.observed_at += Duration::minutes(1);
    failed.sequence = 0;
    failed.previous_digest = None;
    failed.pages[0].page_number = 0;
    failed.pages[0].previous_digest = None;
    failed.pages[0].collection = dataset(vec![]);
    failed.pages[0].collection.status = Status::AccessDenied;
    store
        .record_identity_observations(&normalize(&failed, &config))
        .await
        .unwrap();
    let after = store
        .oauth_context(installation, connector, pending, Utc::now())
        .await
        .unwrap();
    assert_eq!(after.state, "reported_present");
    assert_eq!(after.collection_status, "access_denied");
    assert_eq!(after.last_complete, Some(run.observed_at));
    let projection = serde_json::to_value(&failed).unwrap();
    store
        .queue_oauth_page(installation, connector, "before", "after", &projection)
        .await
        .unwrap();
    assert_eq!(
        store
            .oauth_pending_page(installation, connector, "before")
            .await
            .unwrap()
            .unwrap()
            .0,
        projection
    );
    assert!(
        store
            .oauth_pending_page(installation, connector, "wrong")
            .await
            .is_err()
    );
    assert!(
        store
            .oauth_pending_page(installation, connector, "after")
            .await
            .unwrap()
            .is_none()
    );
    store
        .delete_connector(installation, connector, Utc::now())
        .await
        .unwrap();
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oauth_snapshot_members WHERE connector_instance_id=$1",
    )
    .bind(connector)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(left, 0);
    assert_eq!(
        store
            .oauth_context(installation, connector, pending, Utc::now())
            .await
            .unwrap()
            .state,
        "source_deleted"
    );
}

#[tokio::test]
#[ignore = "requires disposable TALLY_OAUTH_PAGES_TEST_POSTGRES_URL ending in tally_oauth_pages_test"]
#[allow(clippy::too_many_lines)] // Exercise finalization, coverage, interruption and deletion as one lifecycle.
async fn empty_scope_coverage_traversal_expiration_and_pause_preserve_history() {
    let url = std::env::var("TALLY_OAUTH_PAGES_TEST_POSTGRES_URL").unwrap();
    assert!(url.ends_with("/tally_oauth_pages_test"));
    let store = PostgresStore::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let identity = store.get_or_create_installation_identity().await.unwrap();
    let installation = identity.installation_id;
    let connector = Uuid::now_v7();
    store
        .register_connector(
            installation,
            connector,
            &oauth::descriptor(OAuthProvider::Okta),
        )
        .await
        .unwrap();
    let at = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap()
        - Duration::hours(1);
    let config = VendorImportConfig {
        installation_id: installation,
        connector_instance_id: connector,
        implementation_version: "test".into(),
        source_lineage_id: Some("coverage-fixture".into()),
        received_at: Utc::now(),
        checkpoint: Cursor("fixture".into()),
        pseudonymization_key: PseudonymizationKey::new(identity.pseudonymization_key()).unwrap(),
    };
    let run = |minute, scopes| {
        PagedCollection::single(Collection {
            provider: OAuthProvider::Okta,
            tenant_id: "https://fixture.okta.com".into(),
            observed_at: at + Duration::minutes(minute),
            datasets: scopes,
        })
    };
    let empty = |scope: &str, status| CollectedDataset {
        dataset: Dataset::ApplicationGrants,
        scope_id: scope.into(),
        status,
        examined: 0,
        records: vec![],
        window_start: None,
        window_end: None,
    };
    store
        .record_identity_observations(&normalize(
            &run(0, vec![empty("unqueried", Status::NotCollected)]),
            &config,
        ))
        .await
        .unwrap();
    let initial = run(
        1,
        vec![
            dataset(vec![app(1), app(2)]),
            empty("app1", Status::Complete),
            empty("app2", Status::AccessDenied),
        ],
    );
    store
        .record_identity_observations(&normalize(&initial, &config))
        .await
        .unwrap();
    let coverage = store.oauth_coverage(installation).await.unwrap();
    let grants = coverage
        .iter()
        .find(|c| c.connector_instance_id == connector && c.dataset == "application_grants")
        .unwrap();
    assert_eq!(
        (
            grants.scopes,
            grants.complete,
            grants.access_denied,
            grants.not_collected
        ),
        (2, 1, 1, 0),
        "superseded placeholder disappears, real denial remains"
    );
    let traversal = tally_core::OAuthScopeTraversal {
        dataset: Dataset::ApplicationGrants,
        scope_role: OAuthScopeRole::Application,
    };
    let mut unjustified = run(2, vec![]);
    unjustified.completed_traversals.push(traversal.clone());
    assert!(
        store
            .record_identity_observations(&normalize(&unjustified, &config))
            .await
            .is_err(),
        "retirement requires a complete root traversal"
    );
    let mut removed = run(
        2,
        vec![dataset(vec![app(2)]), empty("app2", Status::AccessDenied)],
    );
    removed.completed_traversals.push(traversal);
    store
        .record_identity_observations(&normalize(&removed, &config))
        .await
        .unwrap();
    let scope = oauth::scope_key(
        &config,
        OAuthProvider::Okta,
        &removed.tenant_id,
        Dataset::ApplicationGrants,
        "app1",
    )
    .unwrap();
    let absent:bool=sqlx::query_scalar("SELECT NOT scope_present FROM oauth_inventory_snapshots WHERE connector_instance_id=$1 AND scope_key=$2 ORDER BY observed_at DESC LIMIT 1").bind(connector).bind(scope).fetch_one(store.pool()).await.unwrap();
    assert!(absent);
    let coverage = store.oauth_coverage(installation).await.unwrap();
    let grants = coverage
        .iter()
        .find(|c| c.connector_instance_id == connector && c.dataset == "application_grants")
        .unwrap();
    assert_eq!((grants.scopes, grants.access_denied), (1, 1));
    let mut pending = run(3, vec![dataset(vec![app(3)])]);
    pending.status = SnapshotRunStatus::Running;
    pending.pages[0].final_page = false;
    let rows = normalize(&pending, &config);
    store.record_identity_observations(&rows).await.unwrap();
    let payload = rows
        .iter()
        .find_map(|o| o.oauth.as_ref().filter(|p| p.entity_key.is_some()))
        .unwrap();
    sqlx::query("UPDATE oauth_collection_runs SET expires_at=now()-interval '1 second' WHERE connector_instance_id=$1 AND run_id=$2").bind(connector).bind(pending.run_id).execute(store.pool()).await.unwrap();
    assert_eq!(
        store
            .oauth_context(installation, connector, payload, Utc::now())
            .await
            .unwrap()
            .state,
        "collection_incomplete"
    );
    assert_eq!(
        store
            .oauth_runs(installation)
            .await
            .unwrap()
            .iter()
            .find(|r| r.connector_instance_id == connector)
            .unwrap()
            .status,
        "expired"
    );
    let mut cancelled = run(4, vec![dataset(vec![app(4)])]);
    cancelled.status = SnapshotRunStatus::Running;
    cancelled.pages[0].final_page = false;
    let rows = normalize(&cancelled, &config);
    store.record_identity_observations(&rows).await.unwrap();
    let projection = serde_json::to_value(&cancelled).unwrap();
    store
        .queue_oauth_page(installation, connector, "before", "after", &projection)
        .await
        .unwrap();
    let mut unsafe_projection = projection.clone();
    unsafe_projection["raw_response"] = serde_json::json!({"secret":"PRIVATE-CANARY"});
    assert!(
        store
            .queue_oauth_page(
                installation,
                connector,
                "before",
                "after",
                &unsafe_projection
            )
            .await
            .is_err()
    );
    store
        .put_connector_job(&tally_store_postgres::ConnectorJobSpec {
            job_id: Uuid::now_v7(),
            connector_instance_id: connector,
            mode: tally_store_postgres::ConnectorJobMode::Scheduled,
            status: tally_store_postgres::ConnectorJobStatus::Paused,
            schedule_seconds: Some(3600),
            next_run_at: None,
            config_refs: serde_json::json!({"kind":"oauth_inventory_v1","provider":"okta"}),
            credentials: None,
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
    assert!(
        store
            .oauth_pending_page(installation, connector, "before")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .connector_cursor(connector)
            .await
            .unwrap()
            .unwrap_or_default(),
        ""
    );
    assert_eq!(
        store
            .oauth_runs(installation)
            .await
            .unwrap()
            .iter()
            .find(|r| r.connector_instance_id == connector)
            .unwrap()
            .status,
        "cancelled"
    );
    let mut continuation = cancelled.clone();
    let (digest, page) = digests(&rows);
    continuation.sequence = 1;
    continuation.previous_digest = Some(digest);
    continuation.pages[0].page_number = 1;
    continuation.pages[0].previous_digest = Some(page);
    continuation.pages[0].source_page_key = tally_core::snapshot_digest(&"next").unwrap();
    continuation.pages[0].final_page = true;
    continuation.status = SnapshotRunStatus::Complete;
    assert!(
        store
            .record_identity_observations(&normalize(&continuation, &config))
            .await
            .is_err()
    );
    let complete_members:i64=sqlx::query_scalar("SELECT count(*) FROM oauth_inventory_members WHERE connector_instance_id=$1 AND observed_at=$2").bind(connector).bind(removed.observed_at).fetch_one(store.pool()).await.unwrap();
    assert_eq!(complete_members, 1);
    sqlx::query("UPDATE oauth_collection_runs SET expires_at=now()-interval '5 days' WHERE connector_instance_id=$1 AND run_id=$2").bind(connector).bind(cancelled.run_id).execute(store.pool()).await.unwrap();
    store
        .maintain_identity_history(installation, 1, 1)
        .await
        .unwrap();
    let staged: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oauth_snapshot_members WHERE connector_instance_id=$1 AND run_id=$2",
    )
    .bind(connector)
    .bind(cancelled.run_id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(
        staged, 0,
        "expired staged payloads are removed even when attempt coverage is retained"
    );
    assert_eq!(
        store
            .oauth_runs(installation)
            .await
            .unwrap()
            .iter()
            .find(|r| r.connector_instance_id == connector)
            .unwrap()
            .status,
        "cancelled"
    );
    let surviving:i64=sqlx::query_scalar("SELECT count(*) FROM oauth_inventory_members WHERE connector_instance_id=$1 AND observed_at=$2").bind(connector).bind(removed.observed_at).fetch_one(store.pool()).await.unwrap();
    assert_eq!(surviving, 1);

    store
        .delete_connector(installation, connector, Utc::now())
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires disposable TALLY_OAUTH_PAGES_TEST_POSTGRES_URL ending in tally_oauth_pages_test"]
async fn one_shot_oauth_job_continues_pages_and_replays_then_pauses_after_finalization() {
    use tally_store_postgres::{
        ConnectorJobCompletion, ConnectorJobMode, ConnectorJobSpec, ConnectorJobStatus,
        ConnectorRunStatus,
    };
    let url = std::env::var("TALLY_OAUTH_PAGES_TEST_POSTGRES_URL").unwrap();
    assert!(url.ends_with("/tally_oauth_pages_test"));
    let store = PostgresStore::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let identity = store.get_or_create_installation_identity().await.unwrap();
    let connector = Uuid::now_v7();
    store
        .register_connector(
            identity.installation_id,
            connector,
            &oauth::descriptor(OAuthProvider::Okta),
        )
        .await
        .unwrap();
    let mut at = Utc::now();
    let job = ConnectorJobSpec {
        job_id: Uuid::now_v7(),
        connector_instance_id: connector,
        mode: ConnectorJobMode::OneShot,
        status: ConnectorJobStatus::Enabled,
        schedule_seconds: None,
        next_run_at: Some(at),
        config_refs: serde_json::json!({"kind":"oauth_inventory_v1","provider":"okta"}),
        credentials: None,
        updated_at: at,
    };
    store.put_connector_job(&job).await.unwrap();
    for (outcome, more) in [
        (ConnectorRunStatus::Completed, true),
        (ConnectorRunStatus::Duplicate, true),
        (ConnectorRunStatus::Completed, false),
    ] {
        let owner = Uuid::now_v7();
        let leased = store
            .lease_due_connector_jobs(owner, at, 60, 32)
            .await
            .unwrap();
        assert!(leased.iter().any(|l| l.job_id == job.job_id));
        let result = store
            .complete_connector_job(&ConnectorJobCompletion {
                job_id: job.job_id,
                lease_owner: owner,
                outcome,
                error_code: None,
                finished_at: at,
                catch_up: more,
            })
            .await
            .unwrap();
        assert_eq!(
            result.status,
            if more {
                ConnectorJobStatus::Enabled
            } else {
                ConnectorJobStatus::Paused
            }
        );
        assert_eq!(
            result.next_run_at.map(|next| next.timestamp_millis()),
            more.then_some((at + Duration::seconds(15)).timestamp_millis())
        );
        at += Duration::seconds(16);
    }
    store
        .delete_connector(identity.installation_id, connector, Utc::now())
        .await
        .unwrap();
}
