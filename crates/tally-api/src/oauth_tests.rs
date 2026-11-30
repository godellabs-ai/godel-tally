//! Real storage acceptance for OAuth evidence, including lifecycle and correlation semantics.
use super::*;
use serde_json::json;
use tally_core::{OAuthEvidence, OAuthProvider};
const TENANT: &str = "33333333-3333-4333-8333-333333333333";
const SP: &str = "11111111-1111-4111-8111-111111111111";
fn paged_data(value: serde_json::Value) -> String {
    let collection: tally_connectors::oauth::Collection = serde_json::from_value(value).unwrap();
    serde_json::to_string(&tally_connectors::oauth::PagedCollection::single(
        collection,
    ))
    .unwrap()
}
fn request(
    source: uuid::Uuid,
    at: DateTime<Utc>,
    app_present: bool,
    grant_status: &str,
    grant_present: bool,
) -> ImportPreviewRequest {
    let app = json!({"id":SP,"client_id":"22222222-2222-4222-8222-222222222222","name":"ChatGPT","publisher":"OpenAI","enabled":true,"domains":["openai.com"]});
    let application = if app_present {
        json!([{"type":"application","app":app}])
    } else {
        json!([])
    };
    let grants = if grant_present {
        json!([{"type":"grant","app":app,"grant":{"id":"grant-one","principal":{"kind":"user","id":"44444444-4444-4444-8444-444444444444","email":"person@example.test"},"resource_id":"55555555-5555-4555-8555-555555555555","permissions":["User.Read"],"revoked_at":null}}])
    } else {
        json!([])
    };
    serde_json::from_value(json!({"adapter":"entra_oauth","connector_instance_id":source,"checkpoint":format!("oauth:{}",at.timestamp_millis()),"data":paged_data(json!({"provider":"entra","tenant_id":source.to_string(),"observed_at":at,"datasets":[{"dataset":"service_principals","scope_id":"tenant","status":"complete","examined":application.as_array().unwrap().len(),"records":application,"window_start":null,"window_end":null},{"dataset":"delegated_grants","scope_id":SP,"status":grant_status,"examined":grants.as_array().unwrap().len(),"records":grants,"window_start":null,"window_end":null}]}))})).unwrap()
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
    assert_eq!(receipt.findings_updated, 0);
    assert!(!receipt.content_retained);
    normalized.batch.observations
}
#[tokio::test]
#[ignore = "requires disposable TALLY_OAUTH_TEST_POSTGRES_URL ending in tally_oauth_test and TALLY_TEST_CLICKHOUSE_URL"]
#[allow(clippy::too_many_lines)]
async fn oauth_durable_lifecycle_correlation_replay_and_zero_usage() {
    let url = std::env::var("TALLY_OAUTH_TEST_POSTGRES_URL").unwrap();
    assert!(url.ends_with("/tally_oauth_test"));
    let store = Arc::new(PostgresStore::connect(&url).await.unwrap());
    store.migrate().await.unwrap();
    let identity = store.get_or_create_installation_identity().await.unwrap();
    let installation = identity.installation_id;
    let state = state_from_store(
        store.clone(),
        SecretCipher::from_hex(&"11".repeat(32)).unwrap(),
    )
    .await
    .unwrap();
    let state = estate::with_clickhouse(
        state,
        &std::env::var("TALLY_TEST_CLICKHOUSE_URL").unwrap(),
        "tally_oauth_test",
        90,
        true,
    )
    .await
    .unwrap();
    let source = uuid::Uuid::new_v4();
    let at = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap()
        - chrono::Duration::hours(2);
    let initial = request(source, at, true, "complete", true);
    let rows = admit(&state, initial.clone()).await;
    let grant = rows
        .iter()
        .find(|o| matches!(o.oauth.as_ref().unwrap().evidence, OAuthEvidence::Grant(_)))
        .unwrap();
    let payload = grant.oauth.as_ref().unwrap();
    let context = store
        .oauth_context(installation, source, payload, Utc::now())
        .await
        .unwrap();
    assert_eq!(context.state, "reported_present");
    assert_eq!(context.collection_status, "complete");
    let before = state.observations.observation_count().await.unwrap();
    admit(&state, initial).await;
    assert_eq!(
        state.observations.observation_count().await.unwrap(),
        before
    );
    let activity = state
        .observations
        .activity(installation, None, 0, Utc::now().timestamp_millis())
        .await
        .unwrap();
    assert_eq!(activity.requests, 0);
    // Correlation uses exact tenant/client configuration at event time, without making an actor.
    let mut attribution = tally_core::ActivityAttribution::from(grant);
    attribution.observed_at = at + chrono::Duration::minutes(1);
    assert_eq!(
        store
            .activity_identity_context(installation, &attribution)
            .await
            .unwrap()["resource"]["status"],
        "unresolved",
        "collection does not backdate newly acquired configuration to run start"
    );
    attribution.observed_at = Utc::now();
    let identity_context = store
        .activity_identity_context(installation, &attribution)
        .await
        .unwrap();
    assert_eq!(identity_context["resource"]["status"], "correlated");
    assert_eq!(
        identity_context["resource"]["request_actor_inferred"],
        false
    );
    assert!(grant.actor.identity.is_none());
    assert_eq!(
        identity_context["resource"]["candidates"][0]["relationship"],
        "oauth_grant_subject"
    );
    let mut other = attribution.clone();
    other.saas.tenant_key = Some("other-tenant".into());
    assert_eq!(
        store
            .activity_identity_context(installation, &other)
            .await
            .unwrap()["resource"]["status"],
        "unresolved"
    );
    admit(
        &state,
        request(
            source,
            at + chrono::Duration::minutes(10),
            true,
            "access_denied",
            false,
        ),
    )
    .await;
    let context = store
        .oauth_context(installation, source, payload, Utc::now())
        .await
        .unwrap();
    assert_eq!(context.state, "reported_present");
    assert_eq!(context.collection_status, "access_denied");
    assert_eq!(context.last_complete, Some(at));
    attribution.observed_at = Utc::now();
    assert_eq!(
        store
            .activity_identity_context(installation, &attribution)
            .await
            .unwrap()["resource"]["status"],
        "correlated"
    );
    let coverage = store.oauth_coverage(installation).await.unwrap();
    assert_eq!(
        coverage
            .iter()
            .find(|c| c.connector_instance_id == source && c.dataset == "delegated_grants")
            .unwrap()
            .access_denied,
        1
    );
    // Failed durable append cannot retire either app or grant membership.
    let mut unavailable = state.clone();
    unavailable.observations = Arc::new(
        ObservationBuffer::persistent("http://127.0.0.1:9", "tally_oauth_test", installation, 90)
            .unwrap(),
    );
    let (_, normalized) = normalize_import(
        &request(
            source,
            at + chrono::Duration::minutes(15),
            false,
            "complete",
            false,
        ),
        &identity,
    )
    .unwrap();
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
            .oauth_context(installation, source, payload, Utc::now())
            .await
            .unwrap()
            .state,
        "reported_present"
    );
    assert_eq!(
        store
            .oauth_context(
                installation,
                source,
                payload,
                Utc::now() + chrono::Duration::days(8)
            )
            .await
            .unwrap()
            .state,
        "stale"
    );
    let mut schedule = tally_store_postgres::ConnectorJobSpec {
        job_id: uuid::Uuid::new_v4(),
        connector_instance_id: source,
        mode: tally_store_postgres::ConnectorJobMode::Scheduled,
        status: tally_store_postgres::ConnectorJobStatus::Paused,
        schedule_seconds: Some(3600),
        next_run_at: None,
        config_refs: json!({"kind":"oauth_inventory_v1","provider":"entra"}),
        credentials: None,
        updated_at: Utc::now(),
    };
    store.put_connector_job(&schedule).await.unwrap();
    assert_eq!(
        store
            .oauth_context(installation, source, payload, Utc::now())
            .await
            .unwrap()
            .state,
        "source_disabled"
    );
    schedule.status = tally_store_postgres::ConnectorJobStatus::Enabled;
    schedule.next_run_at = Some(Utc::now() + chrono::Duration::days(1));
    store.put_connector_job(&schedule).await.unwrap();
    // Later complete-empty is absence, never invented revocation.
    admit(
        &state,
        request(
            source,
            at + chrono::Duration::minutes(20),
            true,
            "complete",
            false,
        ),
    )
    .await;
    assert_eq!(
        store
            .oauth_context(installation, source, payload, Utc::now())
            .await
            .unwrap()
            .state,
        "no_longer_reported"
    );
    attribution.observed_at = Utc::now();
    assert_eq!(
        store
            .activity_identity_context(installation, &attribution)
            .await
            .unwrap()["resource"]["status"],
        "unresolved"
    );
    // A previously present grant cannot survive a complete parent app removal.
    admit(
        &state,
        request(
            source,
            at + chrono::Duration::minutes(30),
            true,
            "complete",
            true,
        ),
    )
    .await;
    admit(
        &state,
        request(
            source,
            at + chrono::Duration::minutes(40),
            false,
            "not_collected",
            false,
        ),
    )
    .await;
    assert_eq!(
        store
            .oauth_context(installation, source, payload, Utc::now())
            .await
            .unwrap()
            .state,
        "application_no_longer_reported"
    );
    attribution.observed_at = Utc::now();
    assert_eq!(
        store
            .activity_identity_context(installation, &attribution)
            .await
            .unwrap()["resource"]["status"],
        "unresolved"
    );
    // Durable estate retains typed evidence after immutable log expiry; no fake models/agents.
    let records = state.observations.estate(2000, None).await.unwrap();
    let own: Vec<_> = records
        .iter()
        .filter(|r| r.detail.connector_id == source)
        .collect();
    assert_eq!(own.len(), 2);
    assert!(own.iter().all(|r| matches!(
        r.detail.kind.as_str(),
        "oauth_application" | "oauth_grant"
    ) && r.detail.oauth.is_some()));
    let Json(estate) = crate::estate::inventory(
        axum::extract::State(state.clone()),
        axum::extract::Query(serde_json::from_value(json!({"limit":2000})).unwrap()),
    )
    .await
    .unwrap();
    assert!(
        estate["records"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["detail"]["connector_id"] == source.to_string())
            .all(|r| r["sanctioned"].is_null() && r["oauth_context"]["state"].is_string())
    );
    // Revocation must come from admitted source evidence, not an edited display payload.
    let revoked_source = uuid::Uuid::new_v4();
    let mut revocation = request(revoked_source, at, true, "complete", true);
    let mut evidence: serde_json::Value = serde_json::from_str(&revocation.data).unwrap();
    evidence["pages"][1]["collection"]["records"][0]["grant"]["revoked_at"] = json!(at);
    revocation.data = evidence.to_string();
    let revoked = admit(&state, revocation).await;
    let revoked_payload = revoked
        .iter()
        .find_map(|o| {
            o.oauth
                .as_ref()
                .filter(|p| matches!(p.evidence, OAuthEvidence::Grant(_)))
        })
        .unwrap();
    assert_eq!(
        store
            .oauth_context(installation, revoked_source, revoked_payload, Utc::now())
            .await
            .unwrap()
            .state,
        "explicitly_revoked"
    );
    // Retention must preserve a stale last complete membership behind a later failed read.
    let stale_source = uuid::Uuid::new_v4();
    let old = at - chrono::Duration::days(12);
    let stale_events = admit(&state, request(stale_source, old, true, "complete", true)).await;
    admit(
        &state,
        request(
            stale_source,
            old + chrono::Duration::days(1),
            true,
            "complete",
            true,
        ),
    )
    .await;
    admit(
        &state,
        request(
            stale_source,
            old + chrono::Duration::days(2),
            true,
            "access_denied",
            false,
        ),
    )
    .await;
    store
        .maintain_identity_history(installation, 1, 1)
        .await
        .unwrap();
    let stale_grant = stale_events
        .iter()
        .find_map(|event| {
            event
                .oauth
                .as_ref()
                .filter(|payload| matches!(payload.evidence, OAuthEvidence::Grant(_)))
        })
        .unwrap();
    let lifecycle = store
        .oauth_context(installation, stale_source, stale_grant, Utc::now())
        .await
        .unwrap();
    assert_eq!(lifecycle.state, "stale");
    assert_eq!(lifecycle.collection_status, "access_denied");
    assert_eq!(
        lifecycle.last_complete,
        Some(old + chrono::Duration::days(1))
    );
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth_inventory_snapshots WHERE installation_id=$1 AND connector_instance_id=$2 AND dataset='delegated_grants'").bind(installation).bind(stale_source).fetch_one(store.pool()).await.unwrap();
    assert_eq!(
        remaining, 2,
        "latest complete and latest failed attempt survive; older membership expires"
    );
    sqlx::query("DELETE FROM connector_states WHERE connector_instance_id=$1")
        .bind(stale_source)
        .execute(store.pool())
        .await
        .unwrap();
    // Source deletion does not allow historical evidence to look active.
    sqlx::query("DELETE FROM connector_states WHERE connector_instance_id=$1")
        .bind(source)
        .execute(store.pool())
        .await
        .unwrap();
    assert_eq!(
        store
            .oauth_context(installation, source, payload, Utc::now())
            .await
            .unwrap()
            .state,
        "source_deleted"
    );
}
#[test]
fn oauth_schedule_seals_credentials_and_does_not_expose_them_in_configuration() {
    let source:ConnectorScheduleSourceInput=serde_json::from_value(json!({"source_kind":"entra_oauth","tenant_id":TENANT,"client_id":"22222222-2222-4222-8222-222222222222","client_secret":"fixture-secret"})).unwrap();
    let plan = connector_schedule_source(&source).unwrap();
    assert!(!plan.config_refs.to_string().contains("fixture-secret"));
    let cipher = SecretCipher::from_hex(&"11".repeat(32)).unwrap();
    let sealed = seal_connector_credentials(&cipher, &plan.credentials).unwrap();
    let opened = unseal_connector_credentials(&cipher, sealed.as_ref()).unwrap();
    assert_eq!(opened["client_secret"], "fixture-secret");
    let form = connector_form_configuration(&plan.config_refs, &opened);
    assert!(!form.contains_key("client_secret"));
    assert_eq!(form["collect_sign_ins"], "false");
    assert_eq!(form["sign_in_window_seconds"], "86400");
    // Verify exact public contract and no implicit sign-in access.
    assert!(matches!(
        source,
        ConnectorScheduleSourceInput::EntraOAuth {
            collect_sign_ins: false,
            sign_in_window_seconds: 86400,
            ..
        }
    ));
    assert_eq!(
        tally_connectors::oauth::descriptor(OAuthProvider::Entra).connector_type,
        "entra_oauth_v1"
    );
}

#[tokio::test]
#[ignore = "requires fresh disposable TALLY_OAUTH_UPGRADE_TEST_POSTGRES_URL ending in tally_oauth_upgrade"]
async fn oauth_migration_preserves_legacy_resource_identity_and_alpha5_events() {
    let url = std::env::var("TALLY_OAUTH_UPGRADE_TEST_POSTGRES_URL").unwrap();
    assert!(url.ends_with("/tally_oauth_upgrade"));
    let store = PostgresStore::connect(&url).await.unwrap();
    let mut previous = sqlx::migrate!("../../migrations/postgres");
    previous.migrations.to_mut().retain(|m| m.version <= 20);
    previous.run(store.pool()).await.unwrap();
    let identity = store.get_or_create_installation_identity().await.unwrap();
    let source = uuid::Uuid::new_v4();
    let mut descriptor = tally_connectors::oauth::descriptor(OAuthProvider::Entra);
    descriptor.connector_type = "legacy_saas_fixture".into();
    store
        .register_connector_named(identity.installation_id, source, &descriptor, None)
        .await
        .unwrap();
    let mut event = Observation::new(
        identity.installation_id,
        Utc::now() - chrono::Duration::hours(1),
        tally_core::ConnectorRef {
            instance_id: source,
            connector_type: descriptor.connector_type,
            implementation_version: "previous".into(),
            source_lineage_id: None,
        },
        ObservationKind::SaasCapability,
        tally_core::EvidenceReceipt::RecordDigest {
            algorithm: tally_core::DigestAlgorithm::Sha256,
            digest: "0".repeat(64),
        },
    );
    event.schema_version = "1.0.0-alpha.5".into();
    event.saas.tenant_key = Some("legacy-tenant".into());
    event.saas.application_key = Some("legacy-app".into());
    event.actor.identity=Some(serde_json::from_value(json!({"subject_key":"legacy-user","email":"legacy@example.test","source_subject":"native-user","authority":"source_native"})).unwrap());
    event.inventory.user_role = Some(tally_core::IdentityRole::AssociatedUser);
    store
        .record_identity_observations(&[event.clone()])
        .await
        .unwrap();
    sqlx::query("UPDATE resource_identity_facts SET context=context-'oauth'-'relationship' WHERE connector_instance_id=$1").bind(source).execute(store.pool()).await.unwrap();
    let before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM resource_identity_facts WHERE connector_instance_id=$1",
    )
    .bind(source)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(before, 1);
    let old_json = serde_json::to_string(&event).unwrap();
    assert!(!old_json.contains("oauth"));
    let restored: Observation = serde_json::from_str(&old_json).unwrap();
    assert!(restored.oauth.is_none());
    let mut alpha8 = sqlx::migrate!("../../migrations/postgres");
    alpha8.migrations.to_mut().retain(|m| m.version <= 21);
    alpha8.run(store.pool()).await.unwrap();
    let legacy_scope = "p1_".to_owned() + &"a".repeat(64);
    let legacy_member = "p1_".to_owned() + &"b".repeat(64);
    sqlx::query("INSERT INTO oauth_inventory_snapshots(installation_id,connector_instance_id,scope_key,dataset,observed_at,received_at,status,entity_keys,examined,signature_version) VALUES($1,$2,$3,'application_registrations',$4,$4,'complete',$5,1,'legacy-fixture')")
        .bind(identity.installation_id).bind(source).bind(&legacy_scope).bind(event.observed_at).bind(vec![legacy_member.clone()]).execute(store.pool()).await.unwrap();
    store.migrate().await.unwrap();
    let mut activity = tally_core::ActivityAttribution::from(&restored);
    activity.observed_at = Utc::now();
    let context = store
        .activity_identity_context(identity.installation_id, &activity)
        .await
        .unwrap();
    assert_eq!(context["resource"]["status"], "correlated");
    assert_eq!(
        context["resource"]["candidates"][0]["identity"]["source_subject"],
        "native-user"
    );
    let head: i64 = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(head, tally_store_postgres::POSTGRES_MIGRATION_HEAD);
    let membership:Vec<String>=sqlx::query_scalar("SELECT entity_key FROM oauth_inventory_members WHERE connector_instance_id=$1 AND scope_key=$2").bind(source).bind(legacy_scope).fetch_all(store.pool()).await.unwrap();
    assert_eq!(membership, vec![legacy_member]);
    let coverage = store
        .oauth_coverage(identity.installation_id)
        .await
        .unwrap();
    assert_eq!(coverage.len(), 1);
    assert_eq!(coverage[0].matched, 1);
    assert_eq!(coverage[0].complete, 1);
}

#[test]
fn google_schedule_preserves_secret_on_edit_without_exposing_the_key() {
    let key=json!({"type":"service_account","token_uri":"https://oauth2.googleapis.com/token","client_email":"collector@project.iam.gserviceaccount.com","private_key":"-----BEGIN PRIVATE KEY-----\nSECRET-CANARY","private_key_id":"key-1"}).to_string();
    let mut input = json!({"source_kind":"google_workspace_oauth","customer_id":"Ccustomer","admin_email":"admin@example.test","service_account_json":key});
    let source: ConnectorScheduleSourceInput = serde_json::from_value(input.clone()).unwrap();
    let plan = connector_schedule_source_with_existing(&source, None).unwrap();
    assert_eq!(plan.descriptor.connector_type, "google_workspace_oauth_v1");
    assert!(!plan.config_refs.to_string().contains("CANARY"));
    let form = connector_form_configuration(&plan.config_refs, &plan.credentials);
    assert_eq!(form["customer_id"], "Ccustomer");
    assert!(!form.contains_key("service_account_json"));
    input["service_account_json"] = json!("");
    let edit: ConnectorScheduleSourceInput = serde_json::from_value(input).unwrap();
    assert_eq!(
        connector_schedule_source_with_existing(&edit, Some(&plan.credentials))
            .unwrap()
            .credentials["service_account_json"],
        key
    );
}

#[tokio::test]
#[ignore = "requires disposable TALLY_OAUTH_TEST_POSTGRES_URL ending in tally_oauth_test and TALLY_TEST_CLICKHOUSE_URL"]
#[allow(clippy::too_many_lines)] // Keep the real-store admission, correlation and retirement scenario together.
async fn google_oauth_storage_preserves_independent_user_scopes_and_exact_correlation() {
    let url = std::env::var("TALLY_OAUTH_TEST_POSTGRES_URL").unwrap();
    assert!(url.ends_with("/tally_oauth_test"));
    let store = Arc::new(PostgresStore::connect(&url).await.unwrap());
    store.migrate().await.unwrap();
    let identity = store.get_or_create_installation_identity().await.unwrap();
    let installation = identity.installation_id;
    let state = state_from_store(store.clone(), SecretCipher::from_bytes([9; 32]))
        .await
        .unwrap();
    let state = estate::with_clickhouse(
        state,
        &std::env::var("TALLY_TEST_CLICKHOUSE_URL").unwrap(),
        "tally_oauth_test",
        90,
        true,
    )
    .await
    .unwrap();
    let source = uuid::Uuid::new_v4();
    let customer = format!("C{}", source.simple());
    let at = DateTime::from_timestamp_millis(
        (Utc::now() - chrono::Duration::hours(1)).timestamp_millis(),
    )
    .unwrap();
    let app = json!({"id":"client.apps.googleusercontent.com","client_id":"client.apps.googleusercontent.com","name":"ChatGPT","publisher":null,"enabled":null,"domains":[]});
    let input = |when: DateTime<Utc>, status: &str, present: bool| {
        let records = if present {
            json!([{"type":"grant","app":app,"grant":{"id":"client.apps.googleusercontent.com","principal":{"kind":"user","id":"user1","email":"person@example.test"},"resource_id":null,"permissions":["https://www.googleapis.com/auth/drive.readonly"],"revoked_at":null}}])
        } else {
            json!([])
        };
        serde_json::from_value::<ImportPreviewRequest>(json!({"adapter":"google_workspace_oauth","connector_instance_id":source,"checkpoint":when.timestamp_millis().to_string(),"data":paged_data(json!({"provider":"google_workspace","tenant_id":customer,"observed_at":when,"datasets":[{"dataset":"client_applications","scope_id":"tenant","status":"incomplete","examined":0,"records":[]},{"dataset":"user_grants","scope_id":"user1","status":status,"examined":records.as_array().unwrap().len(),"records":records}]}))})).unwrap()
    };
    let observations = admit(&state, input(at, "complete", true)).await;
    let grant = observations
        .iter()
        .find(|o| matches!(o.oauth.as_ref().unwrap().evidence, OAuthEvidence::Grant(_)))
        .unwrap();
    let known = store
        .oauth_known_grant_subjects(installation, source, "google_workspace", &customer, None)
        .await
        .unwrap();
    assert_eq!(known, vec!["user1"]);
    for (inst, conn, tenant) in [
        (uuid::Uuid::new_v4(), source, customer.as_str()),
        (installation, uuid::Uuid::new_v4(), customer.as_str()),
        (installation, source, "Cother"),
    ] {
        assert_eq!(
            store
                .oauth_known_grant_subjects(inst, conn, "google_workspace", tenant, None)
                .await
                .unwrap(),
            Vec::<String>::new()
        );
    }
    let mut activity = tally_core::ActivityAttribution::from(grant);
    activity.observed_at = Utc::now();
    let context = store
        .activity_identity_context(installation, &activity)
        .await
        .unwrap();
    assert_eq!(context["resource"]["status"], "correlated");
    assert_eq!(context["resource"]["request_actor_inferred"], false);
    assert!(grant.actor.identity.is_none());
    admit(
        &state,
        input(at + chrono::Duration::minutes(2), "access_denied", false),
    )
    .await;
    let context = store
        .oauth_context(
            installation,
            source,
            grant.oauth.as_ref().unwrap(),
            Utc::now(),
        )
        .await
        .unwrap();
    assert_eq!(context.state, "reported_present");
    assert_eq!(context.collection_status, "access_denied");
    admit(
        &state,
        input(at + chrono::Duration::minutes(3), "complete", false),
    )
    .await;
    let context = store
        .oauth_context(
            installation,
            source,
            grant.oauth.as_ref().unwrap(),
            Utc::now(),
        )
        .await
        .unwrap();
    assert_eq!(context.state, "no_longer_reported");
    activity.observed_at = Utc::now();
    assert_eq!(
        store
            .activity_identity_context(installation, &activity)
            .await
            .unwrap()["resource"]["status"],
        "unresolved"
    );
    sqlx::query("DELETE FROM connector_states WHERE connector_instance_id=$1")
        .bind(source)
        .execute(store.pool())
        .await
        .unwrap();
    assert_eq!(
        store
            .oauth_known_grant_subjects(installation, source, "google_workspace", &customer, None)
            .await
            .unwrap(),
        Vec::<String>::new()
    );
}

#[test]
fn okta_schedule_retains_key_on_edit_and_returns_only_nonsecret_configuration() {
    let key = "-----BEGIN PRIVATE KEY-----\nTEST-ONLY-CANARY\n-----END PRIVATE KEY-----";
    let mut input = json!({"source_kind":"okta_oauth","base_url":"https://fixture.okta.com/","client_id":"service-app","key_id":"key1","private_key_pem":key});
    let source: ConnectorScheduleSourceInput = serde_json::from_value(input.clone()).unwrap();
    let plan = connector_schedule_source_with_existing(&source, None).unwrap();
    assert_eq!(plan.descriptor.connector_type, "okta_oauth_v1");
    assert!(!plan.config_refs.to_string().contains("CANARY"));
    let form = connector_form_configuration(&plan.config_refs, &plan.credentials);
    assert_eq!(form["base_url"], "https://fixture.okta.com");
    assert_eq!(form["key_id"], "key1");
    assert!(!form.contains_key("private_key_pem"));
    input["private_key_pem"] = json!("");
    let edit: ConnectorScheduleSourceInput = serde_json::from_value(input).unwrap();
    assert_eq!(
        connector_schedule_source_with_existing(&edit, Some(&plan.credentials))
            .unwrap()
            .credentials["private_key_pem"],
        key
    );
}

#[tokio::test]
#[ignore = "requires disposable TALLY_OAUTH_TEST_POSTGRES_URL ending in tally_oauth_test and TALLY_TEST_CLICKHOUSE_URL"]
#[allow(clippy::too_many_lines)] // Real admission, expiry, revocation and parent-removal lifecycle.
async fn okta_storage_keeps_native_apps_consent_and_token_lifecycles_distinct() {
    let url = std::env::var("TALLY_OAUTH_TEST_POSTGRES_URL").unwrap();
    assert!(url.ends_with("/tally_oauth_test"));
    let store = Arc::new(PostgresStore::connect(&url).await.unwrap());
    store.migrate().await.unwrap();
    let identity = store.get_or_create_installation_identity().await.unwrap();
    let installation = identity.installation_id;
    let state = state_from_store(
        store.clone(),
        SecretCipher::from_hex(&"11".repeat(32)).unwrap(),
    )
    .await
    .unwrap();
    let state = estate::with_clickhouse(
        state,
        &std::env::var("TALLY_TEST_CLICKHOUSE_URL").unwrap(),
        "tally_oauth_test",
        90,
        true,
    )
    .await
    .unwrap();
    let source = uuid::Uuid::new_v4();
    let at = DateTime::from_timestamp_millis(
        (Utc::now() - chrono::Duration::hours(2)).timestamp_millis(),
    )
    .unwrap();
    let app = json!({"id":"app1","client_id":"client1","protocol":"open_id_connect","name":"ChatGPT","enabled":true});
    let saml =
        json!({"id":"client1","client_id":null,"protocol":"saml2","name":"Claude","enabled":true});
    let input = |when: DateTime<Utc>, mode: &str| {
        let apps = if mode == "removed" {
            json!([])
        } else {
            json!([{"type":"application","app":app},{"type":"application","app":saml}])
        };
        let grants = if mode == "removed" {
            json!([])
        } else {
            json!([{"type":"grant","app":app,"grant":{"id":"grant1","principal":{"kind":"user","id":"user1","email":null},"resource_id":"https://fixture.okta.com","permissions":["openid"],"reported_status":"revoked"}}])
        };
        let tokens = if matches!(mode, "denied" | "empty" | "removed") {
            json!([])
        } else {
            json!([{"type":"token_metadata","app":app,"token":{"id":"token1","principal":{"kind":"user","id":"user2","email":null},"issuer":"https://fixture.okta.com/oauth2/default","permissions":["openid"],"created_at":at-chrono::Duration::days(1),"expires_at":if mode=="expired" {at-chrono::Duration::minutes(1)}else{at+chrono::Duration::days(1)},"reported_status":if mode=="revoked"{"revoked"}else{"active"}}}])
        };
        serde_json::from_value::<ImportPreviewRequest>(json!({"adapter":"okta_oauth","connector_instance_id":source,"checkpoint":when.timestamp_millis().to_string(),"data":paged_data(json!({"provider":"okta","tenant_id":format!("https://{}.okta.com",source.simple()),"observed_at":when,"datasets":[
            {"dataset":"application_registrations","scope_id":"tenant","status":"complete","examined":apps.as_array().unwrap().len(),"records":apps},
            {"dataset":"application_grants","scope_id":"app1","status":"complete","examined":grants.as_array().unwrap().len(),"records":grants},
            {"dataset":"refresh_tokens","scope_id":"app1","status":if mode=="denied"{"access_denied"}else{"complete"},"examined":tokens.as_array().unwrap().len(),"records":tokens}
        ]}))})).unwrap()
    };
    let rows = admit(&state, input(at, "active")).await;
    let token = rows
        .iter()
        .find(|o| {
            matches!(
                o.oauth.as_ref().unwrap().evidence,
                OAuthEvidence::TokenMetadata(_)
            )
        })
        .unwrap();
    let grant = rows
        .iter()
        .find(|o| matches!(o.oauth.as_ref().unwrap().evidence, OAuthEvidence::Grant(_)))
        .unwrap();
    let native = rows
        .iter()
        .find(|o| {
            o.oauth
                .as_ref()
                .unwrap()
                .application
                .as_ref()
                .is_some_and(|a| a.client_id.is_none())
        })
        .unwrap();
    assert_ne!(native.saas.application_key, token.saas.application_key);
    assert_eq!(
        store
            .oauth_context(
                installation,
                source,
                grant.oauth.as_ref().unwrap(),
                Utc::now()
            )
            .await
            .unwrap()
            .state,
        "explicitly_revoked"
    );
    let mut activity = tally_core::ActivityAttribution::from(token);
    activity.observed_at = Utc::now();
    let context = store
        .activity_identity_context(installation, &activity)
        .await
        .unwrap();
    assert_eq!(context["resource"]["status"], "correlated");
    assert_eq!(
        context["resource"]["candidates"][0]["relationship"],
        "oauth_token_subject"
    );
    assert_eq!(
        context["resource"]["candidates"][0]["identity"]["source_subject"],
        "user2"
    );
    assert_eq!(context["resource"]["request_actor_inferred"], false);
    let before = state.observations.observation_count().await.unwrap();
    admit(&state, input(at, "active")).await;
    assert_eq!(
        state.observations.observation_count().await.unwrap(),
        before
    );
    for (minute, mode, expected_state, expected_correlation) in [
        (2, "denied", "reported_present", "correlated"),
        (4, "expired", "token_expired", "unresolved"),
        (6, "revoked", "explicitly_revoked", "unresolved"),
        (8, "active", "reported_present", "correlated"),
        (10, "empty", "no_longer_reported", "unresolved"),
        (12, "active", "reported_present", "correlated"),
        (
            14,
            "removed",
            "application_no_longer_reported",
            "unresolved",
        ),
    ] {
        let newer = admit(&state, input(at + chrono::Duration::minutes(minute), mode)).await;
        let payload = newer
            .iter()
            .find(|o| {
                matches!(
                    o.oauth.as_ref().unwrap().evidence,
                    OAuthEvidence::TokenMetadata(_)
                )
            })
            .unwrap_or(token)
            .oauth
            .as_ref()
            .unwrap();
        assert_eq!(
            store
                .oauth_context(installation, source, payload, Utc::now())
                .await
                .unwrap()
                .state,
            expected_state,
            "{mode}"
        );
        assert_eq!(
            store
                .oauth_context(
                    installation,
                    source,
                    token.oauth.as_ref().unwrap(),
                    Utc::now()
                )
                .await
                .unwrap()
                .state,
            expected_state,
            "original event follows current {mode}"
        );
        activity.observed_at = Utc::now();
        assert_eq!(
            store
                .activity_identity_context(installation, &activity)
                .await
                .unwrap()["resource"]["status"],
            expected_correlation,
            "{mode}"
        );
    }
    let projected = rows
        .iter()
        .flat_map(tally_observation_buffer::estate::project)
        .collect::<Vec<_>>();
    let serialized = serde_json::to_value(projected).unwrap();
    let text = serialized.to_string();
    assert!(text.contains("identity_application") && text.contains("oauth_token"));
    assert!(
        rows.iter()
            .all(|o| o.actor.identity.is_none() && !o.service.ai_request && o.agent.key.is_none())
    );
    assert_eq!(
        state
            .observations
            .activity(installation, None, 0, Utc::now().timestamp_millis())
            .await
            .unwrap()
            .requests,
        0
    );
}

#[tokio::test]
#[ignore = "requires disposable TALLY_OAUTH_TEST_POSTGRES_URL and TALLY_TEST_CLICKHOUSE_URL"]
#[allow(clippy::too_many_lines)] // Check the real preview/commit/log/identity boundary across page failures.
async fn oauth_paged_admission_rejects_bad_chains_before_logging_and_activates_only_final_scopes() {
    let url = std::env::var("TALLY_OAUTH_TEST_POSTGRES_URL").unwrap();
    assert!(url.ends_with("/tally_oauth_test"));
    let store = Arc::new(PostgresStore::connect(&url).await.unwrap());
    store.migrate().await.unwrap();
    let identity = store.get_or_create_installation_identity().await.unwrap();
    let installation = identity.installation_id;
    let state = state_from_store(
        store.clone(),
        SecretCipher::from_hex(&"11".repeat(32)).unwrap(),
    )
    .await
    .unwrap();
    let state = estate::with_clickhouse(
        state,
        &std::env::var("TALLY_TEST_CLICKHOUSE_URL").unwrap(),
        "tally_oauth_test",
        90,
        true,
    )
    .await
    .unwrap();
    let source = uuid::Uuid::new_v4();
    let at = Utc::now() - chrono::Duration::minutes(5);
    let mut first = request(source, at, true, "complete", true);
    let mut page: tally_connectors::oauth::PagedCollection =
        serde_json::from_str(&first.data).unwrap();
    page.status = tally_core::SnapshotRunStatus::Running;
    page.pages[1].final_page = false;
    first.data = serde_json::to_string(&page).unwrap();
    let rows = admit(&state, first.clone()).await;
    let grant = rows
        .iter()
        .find(|o| matches!(o.oauth.as_ref().unwrap().evidence, OAuthEvidence::Grant(_)))
        .unwrap();
    let payload = grant.oauth.as_ref().unwrap();
    assert_eq!(
        store
            .oauth_context(installation, source, payload, Utc::now())
            .await
            .unwrap()
            .state,
        "collection_in_progress"
    );
    let mut activity = tally_core::ActivityAttribution::from(grant);
    activity.observed_at = Utc::now();
    assert_eq!(
        store
            .activity_identity_context(installation, &activity)
            .await
            .unwrap()["resource"]["status"],
        "unresolved"
    );
    let before = state.observations.observation_count().await.unwrap();
    page.previous_digest = rows.iter().find_map(|o| match &o.oauth.as_ref()?.evidence {
        OAuthEvidence::CollectionProgress(p) => Some(p.digest.clone()),
        _ => None,
    });
    page.pages.remove(0);
    page.pages[0].previous_digest = rows.iter().find_map(|o| match &o.oauth.as_ref()?.evidence {
        OAuthEvidence::SnapshotPage(p)
            if o.oauth.as_ref()?.dataset == tally_core::OAuthDataset::DelegatedGrants =>
        {
            Some(p.digest.clone())
        }
        _ => None,
    });
    page.pages[0].page_number = 1;
    page.pages[0].final_page = true;
    page.pages[0].source_page_key = tally_core::snapshot_digest(&"native-second-page").unwrap();
    page.pages[0].collection.records.clear();
    page.pages[0].collection.examined = 0;
    page.sequence = 2;
    page.status = tally_core::SnapshotRunStatus::Complete;
    let mut next = first.clone();
    next.checkpoint = "paged-second".into();
    next.data = serde_json::to_string(&page).unwrap();
    let Json(preview) = preview_import(axum::extract::State(state.clone()), Json(next.clone()))
        .await
        .unwrap();
    assert!(
        commit_import(
            axum::extract::State(state.clone()),
            Json(ImportCommitRequest {
                preview: next.clone(),
                confirm_canonical_digest: preview.canonical_digest
            })
        )
        .await
        .is_err()
    );
    assert_eq!(
        state.observations.observation_count().await.unwrap(),
        before,
        "rejected page must not create event/estate records"
    );
    page.sequence = 1;
    next.data = serde_json::to_string(&page).unwrap();
    admit(&state, next.clone()).await;
    let before_replay = state.observations.observation_count().await.unwrap();
    admit(&state, first).await;
    admit(&state, next).await;
    assert_eq!(
        state.observations.observation_count().await.unwrap(),
        before_replay
    );
    let current = store
        .oauth_context(installation, source, payload, Utc::now())
        .await
        .unwrap();
    assert_eq!(current.state, "reported_present");
    assert_eq!(current.pages, 2);
    assert_eq!(current.matched, 1);
    // Activity before finalization stays unresolved after later admission/replay.
    assert_eq!(
        store
            .activity_identity_context(installation, &activity)
            .await
            .unwrap()["resource"]["status"],
        "unresolved"
    );
    activity.observed_at = Utc::now();
    let joined = store
        .activity_identity_context(installation, &activity)
        .await
        .unwrap();
    assert_eq!(joined["resource"]["status"], "correlated");
    assert_eq!(joined["resource"]["request_actor_inferred"], false);
    let runs = store.oauth_runs(installation).await.unwrap();
    assert_eq!(
        runs.iter()
            .find(|r| r.connector_instance_id == source)
            .unwrap()
            .status,
        "complete"
    );
    assert_eq!(
        state
            .observations
            .activity(installation, None, 0, Utc::now().timestamp_millis())
            .await
            .unwrap()
            .requests,
        0
    );
}
