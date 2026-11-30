use super::*;
use serde_json::{Value, json};

#[tokio::test]
#[ignore = "requires native HTTPS API, PostgreSQL, ClickHouse and private preview environment"]
#[allow(clippy::too_many_lines)]
async fn process_native_admission_replay_identity_and_neutral_filters() {
    let base = Url::parse(&env::var("TALLY_RECEIVER_E2E_API_URL").unwrap()).unwrap();
    assert_eq!(base.scheme(), "https");
    assert_eq!(base.host_str(), Some("127.0.0.1"));
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();
    let login = client.post(base.join("/api/v1/auth/login").unwrap())
        .header(header::ORIGIN, env::var("TALLY_URL").unwrap())
        .json(&json!({"email":env::var("TALLY_RECEIVER_E2E_EMAIL").unwrap(),"password":env::var("TALLY_RECEIVER_E2E_PASSWORD").unwrap()}))
        .send().await.unwrap().error_for_status().unwrap();
    let cookie = login.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let postgres = connect_postgres().await.unwrap();
    let identity = postgres
        .get_or_create_installation_identity()
        .await
        .unwrap();
    let at = Utc::now() - chrono::Duration::minutes(1);
    let started = at - chrono::Duration::seconds(2);
    let process_id = format!("synthetic-process-{}", at.timestamp_millis());
    let parent_id = format!("synthetic-parent-{}", at.timestamp_millis());
    let candidate = json!({"kind":"mcp_server","name":"@modelcontextprotocol/server-filesystem"});
    for (adapter, source, label, input) in [
        (
            VendorAdapter::Rapid7Processes,
            "fffffff1-6666-4666-8666-666666666661",
            "Rapid7 process starts · synthetic preview",
            json!([{
                "id":format!("process-{}", at.timestamp_millis()),"observed_at":at,"host_id":"synthetic-rapid7-host","hostname":"synthetic-process-laptop","user":"process-preview@example.test","os":"WINDOWS",
                "process":{"executable":"node.exe","pid":"42","unique_id":process_id,"started_at":started,"parent_executable":"claude.exe","parent_pid":"40","parent_unique_id":parent_id},"candidate":candidate
            }]),
        ),
        (
            VendorAdapter::MicrosoftDefenderApi,
            "fffffff2-6666-4666-8666-666666666662",
            "Defender process starts · synthetic preview",
            json!({"schema_version":tally_connectors::MICROSOFT_DEFENDER_PROJECTION_SCHEMA_VERSION,"customer_ref":"synthetic-defender-tenant","observed_at":at,"events":[{
                "id":format!("process-{}", at.timestamp_millis()),"observed_at":at,"event_table":"DeviceProcessEvents","action_type":"ProcessCreated","device_id":"synthetic-defender-host","hostname":"synthetic-defender-laptop","user_id":"process-preview@example.test","file_name":"node.exe","process_id":"42","process_unique_id":process_id,"process_started_at":started,"parent_file_name":"claude.exe","parent_process_id":"40","parent_unique_id":parent_id,"command_line":"npx @modelcontextprotocol/server-filesystem --token PRIVATE_PROCESS_CANARY /private/project"
            }]}),
        ),
        (
            VendorAdapter::CrowdstrikeEdr,
            "fffffff3-6666-4666-8666-666666666663",
            "CrowdStrike process starts · synthetic preview",
            json!({"schema_version":tally_connectors::CROWDSTRIKE_EDR_DNS_PROJECTION_SCHEMA_VERSION,"customer_ref":"synthetic-crowdstrike-tenant","observed_at":at,"events":[{
                "id":format!("process-{}", at.timestamp_millis()),"observed_at":at,"event_kind":"ProcessRollup2","agent_id":"synthetic-falcon-host","hostname":"synthetic-falcon-laptop","user_id":"process-preview@example.test","executable":"node.exe","process_id":"42","process_unique_id":process_id,"process_started_at":started,"parent_executable":"claude.exe","parent_unique_id":parent_id,"candidate":candidate
            }]}),
        ),
    ] {
        let source = Uuid::parse_str(source).unwrap();
        let lineage = "synthetic_process_start";
        postgres
            .register_connector_named(
                identity.installation_id,
                source,
                &adapter.descriptor(),
                Some(label),
            )
            .await
            .unwrap();
        let input = serde_json::to_vec(&input).unwrap();
        let config = VendorImportConfig {
            installation_id: identity.installation_id,
            connector_instance_id: source,
            implementation_version: env!("CARGO_PKG_VERSION").into(),
            source_lineage_id: Some(lineage.into()),
            received_at: Utc::now(),
            checkpoint: Cursor("synthetic-process".into()),
            pseudonymization_key: PseudonymizationKey::new(identity.pseudonymization_key())
                .unwrap(),
        };
        let outcome = adapter.normalize(&input, &config).unwrap();
        assert_eq!(outcome.batch.observations.len(), 1);
        let id = outcome.batch.observations[0].observation_id;
        for attempt in 0..2 {
            let receipt = commit_through_api(
                &client,
                &base.join("/api/v1/tally/").unwrap(),
                &ApiImportSource {
                    source_rows_ignored: 0,
                    adapter,
                    connector_instance_id: source,
                    source_lineage_id: lineage,
                    checkpoint: "synthetic-process",
                    input: &input,
                    expected_canonical_digest: &outcome.batch.receipt.canonical_digest,
                    cloud: None,
                    casb_account_id: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(receipt.accepted, u64::from(attempt == 0));
            assert_eq!(receipt.findings_updated, 0);
            let events: Value = client.get(base.join(&format!("/api/v1/tally/event-stream?connector_id={source}&kind=process_start&include_identity=true")).unwrap()).header(header::COOKIE,&cookie).send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
            let event = events["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|event| event["observation_id"] == id.to_string())
                .unwrap();
            assert_eq!(event["inventory"]["user_role"], "process_account");
            assert_eq!(event["agent"]["state"], "start_reported");
            assert!(event["service"]["declared_model_id"].is_null());
            assert!(event["network"]["request_count"].is_null());
            assert_eq!(events["findings"], json!([]));
            assert!(!events.to_string().contains("PRIVATE_PROCESS_CANARY"));
            assert!(!events.to_string().contains("/private/project"));
            assert_eq!(
                events["identities"][id.to_string()]["request_actor_inferred"],
                false
            );
        }
        for status in ["authorization_queue", "sanctioned", "unsanctioned"] {
            let events: Value = client.get(base.join(&format!("/api/v1/tally/event-stream?connector_id={source}&kind=process_start&status={status}")).unwrap()).header(header::COOKIE,&cookie).send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
            assert_eq!(events["total"], 0);
        }
    }
}
