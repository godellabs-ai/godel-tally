//! Real `PostgreSQL` + `ClickHouse` admission and resource-association acceptance.
use super::*;
use serde_json::json;
fn request(source: uuid::Uuid, at: DateTime<Utc>, present: bool) -> ImportPreviewRequest {
    let records = if present {
        json!([{"type":"seat_assignment","id":"seat-1","app":{"id":"copilot","name":"GitHub Copilot","domains":[]},"subject":{"kind":"user","id":"user-1","email":"person@example.test"},"status":"assigned"}])
    } else {
        json!([])
    };
    serde_json::from_value(json!({"adapter":"generic_saas_inventory","connector_instance_id":source,"checkpoint":format!("saas:{}",at.timestamp_millis()),"data":json!({"provider":"generic","tenant_id":"example","observed_at":at,"run_id":uuid::Uuid::now_v7(),"sequence":0,"previous_digest":null,"status":"complete","completed_traversals":[],"pages":[{"dataset":"seats","scope_kind":"tenant","scope_id":"tenant","page_number":0,"previous_digest":null,"source_page_key":"a".repeat(64),"final_page":true,"status":"complete","examined":records.as_array().unwrap().len(),"records":records}]}).to_string()})).unwrap()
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
    assert!(preview.saas_checkpoint.is_some());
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
    assert_eq!(
        receipt.saas_checkpoint.unwrap().previous_digest,
        preview.saas_checkpoint.unwrap().previous_digest
    );
    normalized.batch.observations
}
#[tokio::test]
#[ignore = "requires disposable TALLY_SAAS_API_TEST_POSTGRES_URL ending in tally_saas_api_test and TALLY_TEST_CLICKHOUSE_URL"]
#[allow(clippy::too_many_lines)]
async fn saas_durable_admission_associations_and_failed_append_do_not_invent_usage() {
    let url = std::env::var("TALLY_SAAS_API_TEST_POSTGRES_URL").unwrap();
    assert!(url.ends_with("/tally_saas_api_test"));
    let store = Arc::new(PostgresStore::connect(&url).await.unwrap());
    store.migrate().await.unwrap();
    let installation = store
        .get_or_create_installation_identity()
        .await
        .unwrap()
        .installation_id;
    let state = state_from_store(
        store.clone(),
        SecretCipher::from_hex(&"11".repeat(32)).unwrap(),
    )
    .await
    .unwrap();
    let state = estate::with_clickhouse(
        state,
        &std::env::var("TALLY_TEST_CLICKHOUSE_URL").unwrap(),
        "tally_saas_api_test",
        90,
        true,
    )
    .await
    .unwrap();
    let source = uuid::Uuid::now_v7();
    let at = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap()
        - chrono::Duration::hours(1);
    let initial = request(source, at, true);
    let rows = admit(&state, initial.clone()).await;
    let record = rows
        .iter()
        .find(|o| o.saas_inventory.as_ref().unwrap().entity_key.is_some())
        .unwrap();
    let payload = record.saas_inventory.as_ref().unwrap();
    assert_eq!(
        store
            .saas_inventory_context(installation, source, payload, Utc::now())
            .await
            .unwrap()
            .state,
        "reported_present"
    );
    let count = state.observations.observation_count().await.unwrap();
    admit(&state, initial).await;
    assert_eq!(count, state.observations.observation_count().await.unwrap());
    assert_eq!(
        state
            .observations
            .activity(installation, None, 0, Utc::now().timestamp_millis())
            .await
            .unwrap()
            .requests,
        0
    );
    let mut attribution = tally_core::ActivityAttribution::from(record);
    attribution.observed_at = at + chrono::Duration::seconds(30);
    assert_eq!(
        store
            .activity_identity_context(installation, &attribution)
            .await
            .unwrap()["resource"]["status"],
        "unresolved"
    );
    attribution.observed_at = Utc::now();
    let ctx = store
        .activity_identity_context(installation, &attribution)
        .await
        .unwrap();
    assert_eq!(ctx["resource"]["status"], "correlated");
    assert_eq!(ctx["resource"]["request_actor_inferred"], false);
    assert_eq!(
        ctx["resource"]["candidates"][0]["relationship"],
        "seat_assignee"
    );
    assert!(record.actor.identity.is_none());
    let mut other = attribution.clone();
    other.saas.tenant_key = Some("other".into());
    assert_eq!(
        store
            .activity_identity_context(installation, &other)
            .await
            .unwrap()["resource"]["status"],
        "unresolved"
    );
    let projected = tally_observation_buffer::estate::project(record);
    assert_eq!(projected.len(), 1);
    assert_eq!(projected[0].detail.kind, "saas_seat");
    assert!(projected[0].detail.saas_inventory.is_some());
    let identity = store.get_or_create_installation_identity().await.unwrap();
    let (_, empty) = normalize_import(
        &request(source, at + chrono::Duration::minutes(1), false),
        &identity,
    )
    .unwrap();
    let mut unavailable = state.clone();
    unavailable.observations = Arc::new(
        ObservationBuffer::persistent(
            "http://127.0.0.1:9",
            "tally_saas_api_test",
            installation,
            90,
        )
        .unwrap(),
    );
    assert!(
        estate::append_ai(
            &unavailable,
            &empty.batch.observations,
            &empty.batch.receipt.canonical_digest
        )
        .await
        .is_err()
    );
    assert_eq!(
        store
            .saas_inventory_context(installation, source, payload, Utc::now())
            .await
            .unwrap()
            .state,
        "reported_present"
    );
    let Json(stream) = event_stream::event_stream(
        axum::extract::State(state.clone()),
        Query(serde_json::from_value(json!({"page_size":100,"include_identity":true})).unwrap()),
    )
    .await
    .unwrap();
    let stream = serde_json::to_value(stream).unwrap();
    assert_eq!(
        stream["saas_inventory_states"][record.observation_id.to_string()]["state"],
        "reported_present"
    );
    admit(
        &state,
        request(source, at + chrono::Duration::minutes(2), false),
    )
    .await;
    assert_eq!(
        store
            .saas_inventory_context(installation, source, payload, Utc::now())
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
}

#[test]
fn teams_schedule_keeps_application_credentials_sealed_and_opt_out_explicit() {
    let mut input = json!({"source_kind":"teams_inventory","tenant_id":"33333333-3333-4333-8333-333333333333","client_id":"22222222-2222-4222-8222-222222222222","client_secret":"fixture-CANARY","collect_user_apps":true});
    let source: ConnectorScheduleSourceInput = serde_json::from_value(input.clone()).unwrap();
    let plan = connector_schedule_source_with_existing(&source, None).unwrap();
    assert_eq!(plan.descriptor.connector_type, "teams_inventory_v1");
    assert!(!plan.config_refs.to_string().contains("CANARY"));
    let form = connector_form_configuration(&plan.config_refs, &plan.credentials);
    assert_eq!(form["collect_user_apps"], "true");
    assert!(!form.contains_key("client_secret"));
    input["client_secret"] = json!("");
    let edit = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(
        connector_schedule_source_with_existing(&edit, Some(&plan.credentials))
            .unwrap()
            .credentials["client_secret"],
        "fixture-CANARY"
    );
    input["tenant_id"] = json!("https://attacker.invalid");
    let invalid = serde_json::from_value(input).unwrap();
    assert!(connector_schedule_source_with_existing(&invalid, Some(&plan.credentials)).is_err());
}

#[test]
fn github_schedule_scopes_identity_and_retains_only_sealed_token() {
    let mut input = json!({"source_kind":"github_inventory","organization":"Example-Org","tenant_id":"12345","api_token":"fixture-CANARY","collect_copilot_seats":true});
    let source = serde_json::from_value(input.clone()).unwrap();
    let plan = connector_schedule_source_with_existing(&source, None).unwrap();
    assert_eq!(plan.descriptor.connector_type, "github_inventory_v1");
    assert!(!plan.config_refs.to_string().contains("CANARY"));
    let form = connector_form_configuration(&plan.config_refs, &plan.credentials);
    assert_eq!(form["organization"], "example-org");
    assert_eq!(form["tenant_id"], "12345");
    assert_eq!(form["collect_copilot_seats"], "true");
    assert!(!form.contains_key("api_token"));
    input["api_token"] = json!("");
    let edit = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(
        connector_schedule_source_with_existing(&edit, Some(&plan.credentials))
            .unwrap()
            .credentials["api_token"],
        "fixture-CANARY"
    );
    for (key, value) in [
        ("organization", "../other"),
        ("organization", "https://github.com/example"),
        ("tenant_id", "0"),
        ("tenant_id", "012345"),
        ("tenant_id", "54321"),
    ] {
        let mut invalid = input.clone();
        invalid[key] = json!(value);
        assert!(
            connector_schedule_source_with_existing(
                &serde_json::from_value(invalid).unwrap(),
                Some(&plan.credentials)
            )
            .is_err()
        );
    }
}

#[test]
fn agentcore_schedule_fixes_scope_and_switches_credential_modes_without_exposing_keys() {
    let mut input = json!({"source_kind":"aws_agentcore_inventory","account_id":"123456789012","region":"us-east-1","use_collector_identity":false,"aws_access_key_id":"TALLYTESTACCESSKEY","aws_secret_access_key":"fixtureSigningSecretNotReal00000000000000","aws_session_token":"CANARY"});
    let plan = connector_schedule_source_with_existing(
        &serde_json::from_value(input.clone()).unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(plan.descriptor.connector_type, "aws_agentcore_inventory_v1");
    assert!(!plan.config_refs.to_string().contains("CANARY"));
    let form = connector_form_configuration(&plan.config_refs, &plan.credentials);
    assert_eq!(form["account_id"], "123456789012");
    assert_eq!(form["region"], "us-east-1");
    assert_eq!(form["credential_mode"], "access_keys");
    assert!(!form.contains_key("aws_access_key_id") && !form.contains_key("aws_session_token"));
    input["aws_access_key_id"] = json!("");
    input["aws_secret_access_key"] = json!("");
    input.as_object_mut().unwrap().remove("aws_session_token");
    let saved = connector_schedule_source_with_existing(
        &serde_json::from_value(input.clone()).unwrap(),
        Some(&plan.credentials),
    )
    .unwrap();
    assert_eq!(saved.credentials["aws_session_token"], "CANARY");
    input["clear_session_token"] = json!(true);
    let cleared = connector_schedule_source_with_existing(
        &serde_json::from_value(input.clone()).unwrap(),
        Some(&plan.credentials),
    )
    .unwrap();
    assert!(!cleared.credentials.contains_key("aws_session_token"));
    assert!(cleared.credentials.contains_key("aws_secret_access_key"));
    input["use_collector_identity"] = json!(true);
    let role = connector_schedule_source_with_existing(
        &serde_json::from_value(input.clone()).unwrap(),
        Some(&plan.credentials),
    )
    .unwrap();
    assert_eq!(role.credentials.len(), 2);
    for (key, value) in [
        ("account_id", "999999999999"),
        ("region", "eu-west-1"),
        ("region", "us-gov-west-1"),
        ("region", "us-east-1.attacker.invalid"),
    ] {
        let mut invalid = input.clone();
        invalid[key] = json!(value);
        assert!(
            connector_schedule_source_with_existing(
                &serde_json::from_value(invalid).unwrap(),
                Some(&plan.credentials)
            )
            .is_err()
        );
    }
}

#[test]
fn vertex_schedule_keeps_project_identity_and_seals_keys_with_explicit_mode_switching() {
    let key = json!({"type":"service_account","project_id":"fixture-project","client_email":"fixture@fixture-project.iam.gserviceaccount.com","token_uri":"https://oauth2.googleapis.com/token","private_key":format!("{}\nCANARY\n{}\n", "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----")}).to_string();
    let mut input = json!({"source_kind":"vertex_agent_inventory","project_number":"123456789012","region":"us-central1","use_collector_identity":false,"gcp_service_account_json":key});
    let plan = connector_schedule_source_with_existing(
        &serde_json::from_value(input.clone()).unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(plan.descriptor.connector_type, "vertex_agent_inventory_v1");
    assert!(!plan.config_refs.to_string().contains("CANARY"));
    let form = connector_form_configuration(&plan.config_refs, &plan.credentials);
    assert_eq!(form["project_number"], "123456789012");
    assert_eq!(form["credential_mode"], "service_account");
    assert!(!form.contains_key("gcp_service_account_json"));
    input["gcp_service_account_json"] = json!("");
    let retained = connector_schedule_source_with_existing(
        &serde_json::from_value(input.clone()).unwrap(),
        Some(&plan.credentials),
    )
    .unwrap();
    assert_eq!(retained.credentials["gcp_service_account_json"], key);
    for (field, value) in [
        ("project_number", "fixture-project"),
        ("project_number", "012345"),
        ("project_number", "999999999999"),
        ("region", "europe-west1"),
        ("region", "us-central1.attacker.invalid"),
    ] {
        let mut invalid = input.clone();
        invalid[field] = json!(value);
        assert!(
            connector_schedule_source_with_existing(
                &serde_json::from_value(invalid).unwrap(),
                Some(&plan.credentials)
            )
            .is_err()
        );
    }
    let mut invalid = input.clone();
    invalid["gcp_service_account_json"] = json!(key.replace(
        "https://oauth2.googleapis.com/token",
        "https://attacker.invalid/token"
    ));
    assert!(
        connector_schedule_source_with_existing(
            &serde_json::from_value(invalid).unwrap(),
            Some(&plan.credentials)
        )
        .is_err()
    );
    input["use_collector_identity"] = json!(true);
    let identity = connector_schedule_source_with_existing(
        &serde_json::from_value(input).unwrap(),
        Some(&plan.credentials),
    )
    .unwrap();
    assert_eq!(identity.credentials.len(), 2);
    assert_eq!(
        identity.config_refs["credential_mode"],
        "collector_identity"
    );
}
