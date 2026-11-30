//! Actual HTTP acquisition -> durable outbox -> authenticated native HTTPS admission.
use super::*;
use serde_json::{Value, json};

#[tokio::test]
#[ignore = "requires authorized native HTTPS preview, TALLY_POSTGRES_URL, TALLY_RECEIVER_E2E_API_URL, TALLY_TEAMS_E2E_SOURCE and TALLY_SECRET_KEY"]
async fn teams_http_outbox_native_admission_and_restart() {
    native_admission(
        Provider::Teams,
        "TALLY_TEAMS_E2E_SOURCE",
        "Teams installations · synthetic preview",
    )
    .await;
}
#[tokio::test]
#[ignore = "requires authorized native HTTPS preview, TALLY_POSTGRES_URL, TALLY_RECEIVER_E2E_API_URL, TALLY_GITHUB_E2E_SOURCE and TALLY_SECRET_KEY"]
async fn github_http_outbox_native_admission_and_restart() {
    native_admission(
        Provider::GitHub,
        "TALLY_GITHUB_E2E_SOURCE",
        "GitHub installations and seats · synthetic preview",
    )
    .await;
}
#[tokio::test]
#[ignore = "requires authorized HTTPS preview, TALLY_AGENTCORE_E2E_SOURCE, TALLY_POSTGRES_URL and TALLY_SECRET_KEY"]
async fn agentcore_http_outbox_native_admission_and_restart() {
    native_admission(
        Provider::AwsAgentCore,
        "TALLY_AGENTCORE_E2E_SOURCE",
        "AgentCore runtimes · synthetic preview",
    )
    .await;
}
#[tokio::test]
#[ignore = "requires authorized HTTPS preview, TALLY_VERTEX_E2E_SOURCE, TALLY_POSTGRES_URL and TALLY_SECRET_KEY"]
async fn vertex_http_outbox_native_admission_and_restart() {
    native_admission(
        Provider::VertexAgentEngine,
        "TALLY_VERTEX_E2E_SOURCE",
        "Vertex runtimes · synthetic preview",
    )
    .await;
}
#[allow(clippy::too_many_lines)] // Crash/replay the actual shared receipt boundary on every acquired page.
async fn native_admission(provider: Provider, source_env: &str, label: &str) {
    let api = reqwest::Url::parse(&std::env::var("TALLY_RECEIVER_E2E_API_URL").unwrap()).unwrap();
    assert_eq!(api.scheme(), "https");
    assert_eq!(api.host_str(), Some("127.0.0.1"));
    let source = Uuid::parse_str(&std::env::var(source_env).unwrap()).unwrap();
    let url = std::env::var("TALLY_POSTGRES_URL").unwrap();
    let store = PostgresStore::connect(&url).await.unwrap();
    let identity = store.get_or_create_installation_identity().await.unwrap();
    store
        .register_connector(
            identity.installation_id,
            source,
            &inventory::descriptor(provider),
        )
        .await
        .unwrap();
    let import_token = tally_config::SecretCipher::from_env()
        .unwrap()
        .collector_import_token();
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let (origin, task, tenant, adapter) = match provider {
        Provider::Teams => {
            let (origin, task) = super::tests::fixture("small").await;
            (
                origin,
                task,
                "33333333-3333-4333-8333-333333333333",
                "teams_inventory",
            )
        }
        Provider::GitHub => {
            let (origin, task) = super::github_tests::fixture("small").await;
            (origin, task, "12345", "github_inventory")
        }
        Provider::VertexAgentEngine => {
            let (origin, task) = super::vertex_tests::fixture("small").await;
            (origin, task, "123456789012", "vertex_agent_inventory")
        }
        Provider::AwsAgentCore => {
            let (origin, task) = super::agentcore_tests::fixture("small").await;
            (origin, task, "123456789012", "aws_agentcore_inventory")
        }
        _ => panic!("native fixture provider"),
    };
    let lineage = format!(
        "saas:{}",
        serde_json::to_value(provider).unwrap().as_str().unwrap()
    );
    let mut cursor = RunCursor::new(provider, tenant);
    let run_id = cursor.run_id;
    for _ in 0..30 {
        let before = store
            .connector_cursor(source)
            .await
            .unwrap()
            .unwrap_or_default();
        assert!(
            store
                .saas_pending_page(identity.installation_id, source, &before)
                .await
                .unwrap()
                .is_none()
        );
        let config = VendorImportConfig {
            installation_id: identity.installation_id,
            connector_instance_id: source,
            implementation_version: env!("CARGO_PKG_VERSION").into(),
            source_lineage_id: Some(lineage.clone()),
            received_at: Utc::now(),
            checkpoint: Cursor(String::new()),
            pseudonymization_key: PseudonymizationKey::new(identity.pseudonymization_key())
                .unwrap(),
        };
        let collection = PagedCollection {
            provider,
            tenant_id: tenant.into(),
            observed_at: cursor.observed_at,
            run_id,
            sequence: cursor.sequence,
            previous_digest: cursor.previous_digest.clone(),
            status: SnapshotRunStatus::Running,
            completed_traversals: vec![],
            pages: vec![],
        };
        let mut session = Session {
            store: &store,
            config,
            cursor,
            collection,
        };
        match provider {
            Provider::Teams => {
                teams::step_with_token(&mut session, &client, &origin, "fixture-token", true)
                    .await
                    .unwrap();
            }
            Provider::GitHub => github::step_with_token(
                &mut session,
                &client,
                &origin,
                "example-org",
                "fixture-token",
                true,
            )
            .await
            .unwrap(),
            Provider::VertexAgentEngine => vertex::step_with_token(
                &mut session,
                &client,
                &origin,
                "us-central1",
                "FIXTURE_TOKEN_CANARY",
            )
            .await
            .unwrap(),
            Provider::AwsAgentCore => agentcore::step_with_endpoints(
                &mut session,
                &client,
                &super::agentcore_tests::credentials(),
                "us-east-1",
                &format!("{origin}/"),
                &origin,
            )
            .await
            .unwrap(),
            _ => unreachable!(),
        }
        if session.cursor.done && session.collection.status == SnapshotRunStatus::Running {
            session.collection.status = SnapshotRunStatus::Complete;
        }
        let (_, outcome) = project_step(&mut session).await.unwrap();
        session.cursor.previous_digest = outcome.batch.observations.iter().find_map(|o| {
            match &o.saas_inventory.as_ref()?.evidence {
                Evidence::CollectionProgress(p) => Some(p.digest.clone()),
                _ => None,
            }
        });
        session.cursor.sequence += 1;
        let after = session.cursor.encode().unwrap();
        let projection = serde_json::to_value(&session.collection).unwrap();
        assert!(!projection.to_string().contains("CANARY"));
        store
            .queue_saas_page(
                identity.installation_id,
                source,
                &before,
                &after,
                &projection,
            )
            .await
            .unwrap();
        // Reconnect after acquisition; retry uses the durable projection, not another vendor read.
        let reopened = PostgresStore::connect(&url).await.unwrap();
        let (saved, checkpoint) = reopened
            .saas_pending_page(identity.installation_id, source, &before)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(saved, projection);
        assert_eq!(checkpoint, after);
        let request = json!({"adapter":adapter,"connector_instance_id":source,"friendly_name":label,"checkpoint":checkpoint,"source_lineage_id":lineage,"data":serde_json::to_string(&saved).unwrap()});
        let preview: Value = client
            .post(api.join("/api/v1/tally/imports/preview").unwrap())
            .header("x-tally-collector-token", &import_token)
            .json(&request)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            preview["canonical_digest"],
            outcome.batch.receipt.canonical_digest
        );
        let mut commit = request;
        commit["confirm_canonical_digest"] = preview["canonical_digest"].clone();
        for _ in 0..2 {
            let receipt: Value = client
                .post(api.join("/api/v1/tally/imports").unwrap())
                .header("x-tally-collector-token", &import_token)
                .json(&commit)
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(receipt["findings_updated"], 0);
            assert_eq!(receipt["content_retained"], false);
        }
        assert_eq!(
            reopened.connector_cursor(source).await.unwrap().as_deref(),
            Some(after.as_str())
        );
        assert!(
            reopened
                .saas_pending_page(identity.installation_id, source, &after)
                .await
                .unwrap()
                .is_none()
        );
        cursor = RunCursor::decode(&after).unwrap().unwrap();
        if cursor.done {
            break;
        }
    }
    assert!(cursor.done);
    assert!(
        cursor.sequence
            >= if matches!(
                provider,
                Provider::AwsAgentCore | Provider::VertexAgentEngine
            ) {
                2
            } else {
                3
            }
    );
    let runs = store
        .saas_inventory_runs(identity.installation_id)
        .await
        .unwrap();
    let run = runs.iter().find(|r| r.run_id == run_id).unwrap();
    assert_eq!(run.status, "complete");
    assert!(
        run.pages
            >= if matches!(
                provider,
                Provider::AwsAgentCore | Provider::VertexAgentEngine
            ) {
                1
            } else {
                2
            }
    );
    assert_eq!(run.failed_scopes, 0);
    task.abort();
}
