use chrono::{Duration, Utc};
use serde_json::{Value, json};
use tally_connectors::{Cursor, PseudonymizationKey, VendorImportConfig, saas_inventory};
use tally_core::{Hostname, IpAddress, Observation, ObservationKind};
use tally_observation_buffer::estate::{EstateRecord, project};
use uuid::Uuid;

use super::model::{self, Category, EvidenceState, Surface};

const INSTALLATION: Uuid = Uuid::from_u128(9);

/// Merges projected records the way the estate store does: min first, max last, newest detail.
fn estate(observations: Vec<Observation>) -> Vec<EstateRecord> {
    let mut records = std::collections::BTreeMap::<Uuid, EstateRecord>::new();
    for observation in observations {
        for record in project(&observation) {
            records
                .entry(record.id)
                .and_modify(|existing| {
                    existing.first_seen = existing.first_seen.min(record.first_seen);
                    if record.last_seen >= existing.last_seen {
                        existing.last_seen = record.last_seen;
                        existing.detail = record.detail.clone();
                    }
                })
                .or_insert(record);
        }
    }
    records.into_values().collect()
}

fn network(connector: Uuid, connector_type: &str, host: &str, destination: &str) -> Observation {
    let mut o = crate::tests::usage_observation(ObservationKind::HttpMetadata);
    o.installation_id = INSTALLATION;
    o.connector.instance_id = connector;
    o.connector.connector_type = connector_type.into();
    o.actor.hostname = Some(host.into());
    o.destination.host = Some(Hostname::parse(destination).unwrap());
    o
}

fn software(
    connector: Uuid,
    device_key: &str,
    host: &str,
    signature: &str,
    name: &str,
) -> Observation {
    let mut o = crate::tests::usage_observation(ObservationKind::SoftwareInventory);
    o.installation_id = INSTALLATION;
    o.connector.instance_id = connector;
    o.connector.connector_type = "jamf_platform".into();
    o.service = tally_core::ServiceObservation::default();
    o.destination = tally_core::DestinationObservation::default();
    o.actor = tally_core::ActorObservation {
        hostname: Some(host.into()),
        device_key: Some(device_key.into()),
        ..Default::default()
    };
    o.software = Some(tally_core::SoftwareObservation {
        key: format!("{signature}-key"),
        source_id: format!("{signature}-source"),
        name: name.into(),
        version: Some("1.0".into()),
        publisher: None,
        bundle_id: None,
        signature_id: signature.into(),
        signature_version: "test".into(),
        match_basis: "name".into(),
        reported_at: None,
    });
    o
}

fn process(connector: Uuid, host: &str, name: &str) -> Observation {
    let mut o = crate::tests::usage_observation(ObservationKind::ProcessStart);
    o.installation_id = INSTALLATION;
    o.connector.instance_id = connector;
    o.connector.connector_type = "microsoft_defender".into();
    o.service = tally_core::ServiceObservation::default();
    o.destination = tally_core::DestinationObservation::default();
    o.actor = tally_core::ActorObservation {
        hostname: Some(host.into()),
        device_key: Some(format!("{host}-defender")),
        ..Default::default()
    };
    o.agent.key = Some(format!("{host}:{name}"));
    o.agent.name = Some(name.into());
    o.agent.kind = Some("agent".into());
    o
}

fn saas(records: &Value, dataset: &str, scope: (&str, &str), connector: Uuid) -> Vec<Observation> {
    let input = json!({"provider":"generic","tenant_id":"corp","observed_at":Utc::now(),"run_id":Uuid::now_v7(),"sequence":0,"previous_digest":null,"status":"complete","completed_traversals":[],"pages":[{"dataset":dataset,"scope_kind":scope.0,"scope_id":scope.1,"page_number":0,"previous_digest":null,"source_page_key":"a".repeat(64),"final_page":true,"status":"complete","examined":records.as_array().map_or(0, Vec::len),"records":records}]});
    let config = VendorImportConfig {
        installation_id: INSTALLATION,
        connector_instance_id: connector,
        implementation_version: "test".into(),
        source_lineage_id: None,
        received_at: Utc::now(),
        checkpoint: Cursor("test".into()),
        pseudonymization_key: PseudonymizationKey::new(&[7; 32]).unwrap(),
    };
    saas_inventory::import_json(
        &serde_json::to_vec(&input).unwrap(),
        tally_core::SaasInventoryProvider::Generic,
        &config,
    )
    .unwrap()
    .batch
    .observations
}

#[test]
fn two_sources_for_one_device_and_provider_are_one_row_with_both_sources() {
    let zscaler = Uuid::from_u128(1);
    let palo = Uuid::from_u128(2);
    let rows = model::group(&estate(vec![
        network(zscaler, "zscaler", "lap-042", "api.openai.com"),
        network(palo, "palo_alto", "lap-042", "api.openai.com"),
        // A second destination of the same provider stays in the same row.
        network(zscaler, "zscaler", "lap-042", "chatgpt.com"),
    ]));
    let network: Vec<_> = rows
        .iter()
        .filter(|r| r.surface == Surface::Network)
        .collect();
    assert_eq!(network.len(), 1, "{rows:#?}");
    let row = network[0];
    assert_eq!(row.location.as_ref().unwrap().label, "lap-042");
    let connectors: std::collections::BTreeSet<_> =
        row.evidence.iter().map(|e| e.connector_id).collect();
    assert_eq!(connectors.len(), 2);
    assert_eq!(
        row.ai_kind, "provider",
        "named by the registry provider, not one hostname"
    );
    assert_eq!(row.related_ids.len(), 2, "both destinations remain visible");
    assert!(row.location.as_ref().unwrap().hostname_keyed);
}

#[test]
fn the_same_product_on_two_devices_stays_two_rows() {
    let jamf = Uuid::from_u128(3);
    let rows = model::group(&estate(vec![
        software(jamf, "device-a", "MBP-017", "claude", "Claude"),
        software(jamf, "device-b", "MBP-018", "claude", "Claude"),
    ]));
    let installed: Vec<_> = rows
        .iter()
        .filter(|r| r.surface == Surface::DeviceApp)
        .collect();
    assert_eq!(installed.len(), 2);
    assert!(
        installed
            .iter()
            .all(|r| r.state(0) == Some(EvidenceState::Installed))
    );
    let mut devices: Vec<_> = installed
        .iter()
        .map(|r| r.location.as_ref().unwrap().label.clone())
        .collect();
    devices.sort();
    assert_eq!(devices, ["MBP-017", "MBP-018"]);
    assert!(
        installed
            .iter()
            .all(|r| !r.location.as_ref().unwrap().hostname_keyed)
    );
}

#[test]
fn process_and_install_fold_only_when_the_resolver_confirms_one_device() {
    let rows = model::group(&estate(vec![
        software(
            Uuid::from_u128(3),
            "device-a",
            "lap-099",
            "cursor",
            "Cursor",
        ),
        process(Uuid::from_u128(4), "LAP-099", "Cursor"),
        // Claude Code is not Claude Desktop; it never becomes a fold candidate.
        process(Uuid::from_u128(4), "lap-099", "Claude Code"),
        software(
            Uuid::from_u128(3),
            "device-a",
            "lap-099",
            "claude",
            "Claude",
        ),
    ]));
    assert_eq!(rows.len(), 4);
    let pairs = model::fold_candidates(&rows);
    assert_eq!(pairs.len(), 1);
    let (a, b) = pairs[0];
    assert_eq!(rows[a].product, rows[b].product);
    // Unconfirmed: nothing folds.
    assert_eq!(model::fold(rows.clone(), &[]).len(), 4);
    let folded = model::fold(rows, &pairs);
    assert_eq!(folded.len(), 3);
    let cursor = folded
        .iter()
        .find(|r| r.product.as_deref() == Some("software:cursor"))
        .unwrap();
    assert_eq!(
        cursor.ai_kind, "software",
        "the inventory record stays primary"
    );
    assert_eq!(cursor.ai_ids.len(), 2);
    let states: Vec<_> = cursor.evidence.iter().map(|e| e.state).collect();
    assert!(
        states.contains(&EvidenceState::Installed) && states.contains(&EvidenceState::ProcessStart)
    );
    assert_eq!(cursor.state(0), Some(EvidenceState::ProcessStart));
}

#[test]
fn activity_outside_the_window_does_not_lead_but_inventory_remains() {
    let mut old = process(Uuid::from_u128(4), "lap-099", "Cursor");
    old.observed_at = Utc::now() - Duration::days(90);
    let rows = model::group(&estate(vec![
        software(
            Uuid::from_u128(3),
            "device-a",
            "lap-099",
            "cursor",
            "Cursor",
        ),
        old,
    ]));
    let since = (Utc::now() - Duration::days(30)).timestamp_millis();
    let process_row = rows.iter().find(|r| r.ai_kind == "agent").unwrap();
    assert_eq!(
        process_row.state(since),
        None,
        "old activity is out of scope"
    );
    assert_eq!(process_row.state(0), Some(EvidenceState::ProcessStart));
    let installed = rows.iter().find(|r| r.ai_kind == "software").unwrap();
    assert_eq!(installed.state(since), Some(EvidenceState::Installed));
}

#[test]
fn dns_lookups_blocked_outcomes_and_source_addresses_stay_distinct() {
    let dns = |network_key: Option<&str>| {
        let mut o = network(
            Uuid::from_u128(5),
            "aws_route53_resolver_v1",
            "ignored",
            "api.openai.com",
        );
        o.kind = ObservationKind::DnsQuery;
        o.actor = tally_core::ActorObservation {
            source_ip: Some(IpAddress::parse("10.1.2.3").unwrap()),
            ..Default::default()
        };
        o.network.network_key = network_key.map(str::to_owned);
        o.service.ai_request = false;
        o
    };
    let mut blocked = network(
        Uuid::from_u128(1),
        "zscaler",
        "lap-042",
        "api.anthropic.com",
    );
    blocked.service.vendor_application_id = Some("svc.anthropic.api".into());
    blocked.service.ai_request = false;
    blocked.outcome.action = Some("Blocked".into());
    let rows = model::group(&estate(vec![dns(Some("vpc-a")), blocked]));
    let anthropic = rows
        .iter()
        .find(|r| r.location.as_ref().is_some_and(|l| l.label == "lap-042"))
        .unwrap();
    assert_eq!(anthropic.state(0), Some(EvidenceState::NetworkContact));
    assert_eq!(anthropic.evidence[0].outcome.as_deref(), Some("Blocked"));
    let address = rows
        .iter()
        .find(|r| {
            r.location
                .as_ref()
                .is_some_and(|l| l.kind == "source_address")
        })
        .expect("a scoped DNS source address is a labelled location");
    assert!(!address.location.as_ref().unwrap().hostname_keyed);
    assert_eq!(address.state(0), Some(EvidenceState::DnsLookup));
    // Without a network scope there is no device at all; the lookup stays a lookup.
    let rows = model::group(&estate(vec![dns(None)]));
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert!(rows[0].location.is_none());
    assert_eq!(rows[0].surface, Surface::Network);
    assert_eq!(
        rows[0].category(),
        Category::Browser,
        "web AI seen in a lookup is a browser surface"
    );
    assert_eq!(rows[0].state(0), Some(EvidenceState::DnsLookup));
}

#[test]
fn seats_attach_to_their_application_and_keep_the_subject_role() {
    let connector = Uuid::from_u128(6);
    let observations = saas(
        &json!([
            {"type":"seat_assignment","id":"seat-1","app":{"id":"copilot","name":"GitHub Copilot","domains":[]},"subject":{"kind":"user","id":"user-1","email":"dana@example.com"},"status":"assigned"},
            {"type":"seat_assignment","id":"seat-2","app":{"id":"copilot","name":"GitHub Copilot","domains":[]},"subject":{"kind":"user","id":"user-2","email":"ravi@example.com"},"status":"assigned"}
        ]),
        "seats",
        ("tenant", "tenant"),
        connector,
    );
    let rows = model::group(&estate(observations));
    assert_eq!(
        rows.len(),
        1,
        "seats are associations, not separate AI items: {rows:#?}"
    );
    let row = &rows[0];
    assert_eq!(row.name, "GitHub Copilot");
    assert_eq!(row.state(0), Some(EvidenceState::SeatAssigned));
    let mut subjects: Vec<_> = row
        .reported_identities
        .iter()
        .map(|i| (i.label.as_str(), i.role.as_str()))
        .collect();
    subjects.sort_unstable();
    assert_eq!(
        subjects,
        [
            ("dana@example.com", "associated_user"),
            ("ravi@example.com", "associated_user")
        ]
    );
    assert!(row.matches("dana@"));
}

#[test]
fn similarly_named_apps_in_different_teams_remain_separate() {
    let connector = Uuid::from_u128(7);
    let install = |team: &str| {
        saas(
            &json!([{"type":"application_installation","id":format!("install-{team}"),"app":{"id":"chatgpt","name":"ChatGPT"},"status":"installed","subject":{"kind":"group","id":team}}]),
            "applications",
            ("group", team),
            connector,
        )
    };
    let mut observations = install("team-1");
    observations.extend(install("team-2"));
    let rows = model::group(&estate(observations));
    let apps: Vec<_> = rows
        .iter()
        .filter(|r| r.surface == Surface::SaasApp)
        .collect();
    assert_eq!(apps.len(), 2, "{rows:#?}");
    assert!(
        apps.iter()
            .all(|r| r.state(0) == Some(EvidenceState::Installed))
    );
    assert_ne!(apps[0].location, apps[1].location);
}

#[test]
fn row_keys_are_stable_across_rebuilds() {
    let observations = vec![network(
        Uuid::from_u128(1),
        "zscaler",
        "lap-042",
        "api.openai.com",
    )];
    let a: Vec<_> = model::group(&estate(observations.clone()))
        .into_iter()
        .map(|r| r.key)
        .collect();
    let b: Vec<_> = model::group(&estate(observations))
        .into_iter()
        .map(|r| r.key)
        .collect();
    assert_eq!(a, b);
}

fn oauth(evidence: &Value, application: bool) -> Observation {
    let mut o = crate::tests::usage_observation(ObservationKind::OAuthInventory);
    o.installation_id = INSTALLATION;
    o.connector.instance_id = Uuid::from_u128(8);
    o.connector.connector_type = "entra_oauth_v1".into();
    o.service = tally_core::ServiceObservation::default();
    o.destination = tally_core::DestinationObservation::default();
    o.actor = tally_core::ActorObservation::default();
    let entity = evidence["type"].as_str().unwrap_or("record");
    o.oauth = Some(
        serde_json::from_value(json!({
            "provider": "entra", "tenant_id": "tenant", "dataset": "delegated_grants", "scope_key": "scope",
            "entity_key": entity, "application_key": "client",
            "application": application.then(|| json!({"source_id": "app-1", "name": "ChatGPT", "client_id": "client", "signature_id": "openai", "signature_version": "2026-10-28.1", "match_basis": "application_name"})),
            "evidence": evidence,
        }))
        .unwrap(),
    );
    o
}

#[test]
fn oauth_grants_and_tokens_are_associations_of_one_application_row() {
    let principal = json!({"kind": "user", "source_id": "user", "identity": {"subject_key": "s", "email": "person@example.test"}});
    let rows = model::group(&estate(vec![
        oauth(&json!({"type": "application"}), true),
        oauth(
            &json!({"type": "grant", "source_id": "grant-1", "permissions": ["User.Read"], "principal": principal}),
            true,
        ),
    ]));
    assert_eq!(rows.len(), 1, "{rows:#?}");
    let row = &rows[0];
    assert_eq!(row.name, "ChatGPT");
    assert_eq!(row.surface, Surface::OauthApp);
    assert!(
        row.evidence
            .iter()
            .any(|e| e.state == EvidenceState::AccessGranted)
    );
    assert_eq!(row.state(0), Some(EvidenceState::Configured));
    assert_eq!(row.reported_identities.len(), 1);
    assert_eq!(
        row.reported_identities[0].role, "associated_user",
        "a consent subject, never a request actor"
    );
    assert_eq!(
        row.reported_identities[0].state,
        EvidenceState::AccessGranted
    );
}

#[test]
fn collection_pages_and_progress_never_become_inventory() {
    // An empty paged collection produces only snapshot page and progress control records.
    let page = saas(
        &json!([]),
        "seats",
        ("tenant", "tenant"),
        Uuid::from_u128(6),
    );
    assert_ne!(
        page.len(),
        0,
        "the empty collection still reports its pages"
    );
    assert!(model::group(&estate(page)).is_empty());
}

#[test]
fn mcp_calls_and_configuration_keep_their_distinct_states() {
    let mcp = |evidence: &str| {
        let mut o = crate::tests::usage_observation(ObservationKind::AgentActivity);
        o.installation_id = INSTALLATION;
        o.connector.connector_type = "kong_mcp_audit_v1".into();
        o.service = tally_core::ServiceObservation::default();
        o.destination = tally_core::DestinationObservation::default();
        o.mcp = Some(
            serde_json::from_value(json!({"server_key": "mcp.context7", "server_name": "Context7", "evidence": evidence, "method": "tools/call", "tool_name": "query-docs"}))
                .unwrap(),
        );
        o
    };
    let rows = model::group(&estate(vec![mcp("tool_call")]));
    let server = rows
        .iter()
        .find(|r| r.surface == Surface::Mcp)
        .expect("MCP row");
    assert_eq!(server.state(0), Some(EvidenceState::RequestObserved));
    assert_eq!(
        server.category(),
        Category::Mcp,
        "MCP servers are counted apart from the agents that use them"
    );
    assert!(
        server.reported_identities.is_empty(),
        "no person is invented"
    );
    assert!(
        server.matches("query-docs"),
        "tools are searchable on their server"
    );
    let rows = model::group(&estate(vec![mcp("configuration")]));
    let config = rows.iter().find(|r| r.surface == Surface::Mcp).unwrap();
    assert_eq!(config.state(0), Some(EvidenceState::Configured));
    assert_eq!(config.category(), Category::Mcp, "found in configuration");
    let rows = model::group(&estate(vec![mcp("tool_denied")]));
    let denied = rows.iter().find(|r| r.surface == Surface::Mcp).unwrap();
    assert!(
        denied
            .evidence
            .iter()
            .any(|e| e.outcome.as_deref() == Some("Denied"))
    );
}

#[test]
fn repeated_process_starts_on_one_device_are_one_row() {
    let start = |pid: u32, connector: u128, connector_type: &str| {
        let mut o = process(Uuid::from_u128(connector), "lap-7", "Claude Code");
        o.connector.connector_type = connector_type.into();
        o.agent.key = Some(format!("process-instance-{pid}"));
        o
    };
    let rows = model::group(&estate(vec![
        start(1, 4, "microsoft_defender"),
        start(2, 4, "microsoft_defender"),
        start(3, 10, "crowdstrike"),
    ]));
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(rows[0].ai_ids.len(), 3, "every instance stays inspectable");
    assert_eq!(rows[0].evidence.len(), 3);
    let other = model::group(&estate(vec![start(1, 4, "microsoft_defender"), {
        let mut o = start(2, 4, "microsoft_defender");
        o.actor.hostname = Some("lap-8".into());
        o
    }]));
    assert_eq!(other.len(), 2, "different devices stay separate");
}

#[test]
fn authorization_queue_holds_only_undecided_decidable_items() {
    use super::{Review, ReviewStatus};
    let status = |value: Value| Review::of(&value).status;
    let provider = json!({"detail": {"kind": "provider"}, "registry_id": Uuid::from_u128(1), "sanctioned": null});
    assert_eq!(status(provider.clone()), ReviewStatus::AuthorizationQueue);
    let mut decided = provider;
    decided["sanctioned"] = json!(false);
    assert_eq!(status(decided), ReviewStatus::Unsanctioned);
    assert_eq!(
        status(json!({"detail": {"kind": "mcp_server"}, "sanctioned": true})),
        ReviewStatus::Sanctioned
    );
    assert_eq!(
        status(json!({"detail": {"kind": "agent"}, "sanctioned": null})),
        ReviewStatus::AuthorizationQueue
    );
    // A flag asks for a second look: a flagged item waits in the queue whatever it was decided as
    // (a provider sanctioned by default, say), and leaves it when the flag is cleared.
    for decision in [json!(true), json!(false), json!(null)] {
        let flagged = |flag: bool| {
            Review::of(
                &json!({"detail": {"kind": "provider"}, "registry_id": Uuid::from_u128(1),
                "sanctioned": decision, "flagged": flag}),
            )
        };
        assert_eq!(flagged(true).status, ReviewStatus::AuthorizationQueue);
        assert_eq!(
            flagged(true).sanctioned,
            decision.as_bool(),
            "the decision itself is kept"
        );
        assert!(flagged(true).flagged);
        assert_eq!(
            flagged(false).status == ReviewStatus::AuthorizationQueue,
            decision.is_null()
        );
    }
    // Neutral inventory never queues: installed software, OAuth and SaaS inventory take no decision.
    for neutral in [
        json!({"detail": {"kind": "software"}, "sanctioned": null}),
        json!({"detail": {"kind": "oauth_grant"}, "sanctioned": null}),
        json!({"detail": {"kind": "saas_application", "saas_inventory": {}}, "sanctioned": null}),
        json!({"detail": {"kind": "managed_agent_inventory"}, "sanctioned": null}),
        json!({"detail": {"kind": "provider"}, "sanctioned": null}),
        json!({"detail": {"kind": "agent"}, "decision_managed": true, "sanctioned": null}),
        json!({"detail": {"kind": "software"}, "sanctioned": null, "flagged": true}),
    ] {
        assert_eq!(status(neutral), ReviewStatus::NotApplicable);
    }
}

#[test]
fn inventory_collection_steps_are_not_reported_as_actions() {
    let row = |state: EvidenceState, outcome: &str| {
        let mut record =
            estate(vec![process(Uuid::from_u128(1), "lap-1", "Claude Code")]).remove(0);
        record.detail.outcome = Some(outcome.into());
        super::model::evidence_for_test(&record, state).outcome
    };
    assert_eq!(row(EvidenceState::Configured, "resource_enumerated"), None);
    assert_eq!(
        row(EvidenceState::NetworkContact, "Blocked").as_deref(),
        Some("Blocked")
    );
}

/// One local-host scan of a laptop, normalized and projected as the server does on upload.
fn local_host_rows(records: &serde_json::Value) -> Vec<model::Row> {
    let source = Uuid::from_u128(77);
    let snapshot = json!({
        "contract_version": "local-host/1",
        "run_id": Uuid::nil(),
        "collected_at": Utc::now() - Duration::minutes(1),
        "mode": "initial",
        "device": {"device_key": format!("lh1_{}", "cd".repeat(32)), "label": "Build laptop", "os": "macos", "os_version": "15.1"},
        "account": {"name": "jdoe", "kind": "person"},
        "signature_versions": {"registry": "2026.11.1", "software": "2026-10-28.1", "process": "x"},
        "collectors": [],
        "records": records
    });
    let config = VendorImportConfig {
        installation_id: INSTALLATION,
        connector_instance_id: source,
        implementation_version: "test".into(),
        source_lineage_id: None,
        received_at: Utc::now(),
        checkpoint: Cursor("local-host:test".into()),
        pseudonymization_key: PseudonymizationKey::new(&[3; 32]).unwrap(),
    };
    let input = serde_json::to_vec(&snapshot).unwrap();
    let outcome = tally_connectors::local_host::import_local_host_json(&input, &config).unwrap();
    let parsed = tally_connectors::local_host::parse_snapshot(&input, Utc::now()).unwrap();
    let mut records = estate(outcome.batch.observations);
    for browser in tally_connectors::local_host::browser_observations(&parsed, &config).unwrap() {
        records.extend(tally_observation_buffer::estate::project_browser_use(
            &browser,
        ));
    }
    model::group(&records)
}

#[test]
fn a_local_host_scan_is_one_computer_and_only_what_ran_is_running() {
    let rows = local_host_rows(&json!([
        {"type": "browser_ai_use", "product_id": "app.openai.chatgpt", "browser": "safari", "last_active_day": Utc::now().date_naive(), "active_days_30": 3},
        {"type": "installed_application", "signature_id": "cursor", "name": "Cursor", "version": "2.1", "publisher": null, "bundle_id": "com.todesktop.230313mzl4w4u92"},
        {"type": "running_process", "kind": "agent", "name": "Claude Code"},
        {"type": "model_server", "fingerprint_id": "fingerprint.ollama.version_v1", "port": 11434, "models": ["llama3.1:8b", "qwen2.5:7b"], "loaded_models": ["qwen2.5:7b"]},
        {"type": "model_artifact", "store": "hugging_face", "model": "org/one"},
        {"type": "model_artifact", "store": "hugging_face", "model": "org/two"},
        {"type": "mcp_server", "client": "cursor", "server_name": "files", "transport": "stdio", "package": "@modelcontextprotocol/server-filesystem", "remote_host": null}
    ]));
    let by_name = |name: &str| {
        rows.iter()
            .find(|r| r.name == name)
            .unwrap_or_else(|| panic!("{name} missing from {rows:#?}"))
    };
    let chatgpt = by_name("app.openai.chatgpt");
    assert_eq!(chatgpt.surface, Surface::Network);
    assert_eq!(chatgpt.evidence[0].state, EvidenceState::BrowserVisit);
    assert_eq!(
        chatgpt.category(),
        Category::Browser,
        "a recorded browser visit"
    );
    assert_eq!(
        by_name("Cursor").category(),
        Category::Coding,
        "an AI editor is a coding agent, even found installed"
    );
    assert_eq!(by_name("Claude Code").category(), Category::Coding);
    assert_eq!(by_name("Ollama server").category(), Category::Models);
    assert_eq!(
        chatgpt.reported_identities[0].label, "jdoe",
        "the account whose history this is"
    );
    let expectations = [
        ("Cursor", Surface::DeviceApp, EvidenceState::Installed),
        ("Claude Code", Surface::Agent, EvidenceState::Running),
        ("Ollama server", Surface::LocalModel, EvidenceState::Running),
        (
            "qwen2.5:7b · Ollama",
            Surface::LocalModel,
            EvidenceState::Running,
        ),
        (
            "llama3.1:8b · Ollama",
            Surface::LocalModel,
            EvidenceState::FilesOnDisk,
        ),
        (
            "org/one (Hugging Face model files)",
            Surface::LocalModel,
            EvidenceState::FilesOnDisk,
        ),
        ("files", Surface::Mcp, EvidenceState::Configured),
    ];
    for (name, surface, state) in expectations {
        let row = by_name(name);
        assert_eq!(
            (row.surface, row.evidence[0].state),
            (surface, state),
            "{name}"
        );
    }
    let running: Vec<_> = rows
        .iter()
        .filter(|r| r.state(0) == Some(EvidenceState::Running))
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(
        running.len(),
        3,
        "installed apps and files are never running: {running:?}"
    );
    let files = by_name("org/two (Hugging Face model files)");
    assert_eq!(files.product, None, "model folders are not one product");
    let locations: std::collections::BTreeSet<_> = rows
        .iter()
        .filter_map(|r| r.location.as_ref().map(|l| (l.id, l.label.clone())))
        .collect();
    assert_eq!(locations.len(), 1, "one computer: {locations:?}");
    assert!(
        rows.iter()
            .all(|r| !r.location.as_ref().unwrap().hostname_keyed),
        "a scanned computer is keyed by its device key, not its hostname"
    );
    assert_eq!(locations.iter().next().unwrap().1, "Build laptop");
}

#[test]
fn a_process_missing_from_the_latest_scan_is_no_longer_running() {
    let mut rows = local_host_rows(&json!([
        {"type": "installed_application", "signature_id": "cursor", "name": "Cursor", "version": "2.1", "publisher": null, "bundle_id": "com.todesktop.230313mzl4w4u92"},
        {"type": "running_process", "kind": "agent", "name": "Claude Code"}
    ]));
    let source = rows[0].evidence[0].connector_id;
    let scanned = rows
        .iter()
        .find(|r| r.name == "Claude Code")
        .unwrap()
        .evidence[0]
        .last_seen;
    let state =
        |rows: &[model::Row], name: &str| rows.iter().find(|r| r.name == name).unwrap().state(0);
    // The same scan is still the latest: Claude Code is running.
    model::mark_stopped(
        &mut rows,
        &std::collections::HashMap::from([(source, scanned)]),
    );
    assert_eq!(state(&rows, "Claude Code"), Some(EvidenceState::Running));
    // A later snapshot without it: it stopped. Installed software is unaffected.
    model::mark_stopped(
        &mut rows,
        &std::collections::HashMap::from([(source, scanned + 60_000)]),
    );
    assert_eq!(state(&rows, "Claude Code"), Some(EvidenceState::Stopped));
    assert_eq!(state(&rows, "Cursor"), Some(EvidenceState::Installed));
}

#[test]
fn browser_use_lists_before_what_is_only_installed_and_pages_follow_the_same_order() {
    let rows = local_host_rows(&json!([
        {"type": "browser_ai_use", "product_id": "app.openai.chatgpt", "browser": "chrome", "last_active_day": (Utc::now() - Duration::days(3)).date_naive(), "active_days_30": 2},
        {"type": "installed_application", "signature_id": "cursor", "name": "Cursor", "version": "2.1", "publisher": null, "bundle_id": "com.todesktop.230313mzl4w4u92"},
        {"type": "running_process", "kind": "agent", "name": "Claude Code"},
        {"type": "model_artifact", "store": "hugging_face", "model": "org/one"},
        {"type": "model_artifact", "store": "hugging_face", "model": "org/two"},
        {"type": "mcp_server", "client": "cursor", "server_name": "files", "transport": "stdio", "package": "@modelcontextprotocol/server-filesystem", "remote_host": null}
    ]));
    let since = (Utc::now() - Duration::days(30)).timestamp_millis();
    let mut sorted: Vec<&model::Row> = rows.iter().collect();
    sorted.sort_by_cached_key(|row| (row.order(since), row.key.clone()));
    let states: Vec<_> = sorted.iter().map(|r| r.state(since).unwrap()).collect();
    assert_eq!(
        &states[..2],
        [EvidenceState::Running, EvidenceState::BrowserVisit],
        "the scan stamps installed items now, but browser use from days ago is still activity: {states:?}"
    );
    assert!(states[2..].iter().all(|s| !s.is_activity()), "{states:?}");

    let mut paged = Vec::new();
    let mut cursor = None;
    loop {
        let page: Vec<_> = super::after_cursor(sorted.clone(), cursor.as_deref(), since)
            .unwrap()
            .into_iter()
            .take(2)
            .collect();
        let Some(last) = page.last() else { break };
        cursor = Some(super::cursor_of(last, since));
        paged.extend(page.iter().map(|r| r.key.clone()));
    }
    assert_eq!(
        paged,
        sorted.iter().map(|r| r.key.clone()).collect::<Vec<_>>(),
        "pages neither skip nor repeat rows"
    );
    assert!(super::after_cursor(sorted, Some("1~not-a-time"), since).is_err());
}

#[test]
fn versions_of_one_installed_product_on_one_device_are_one_row() {
    // F-015: Intune reported Claude 2.1.317, 2.1.321 and 5.1231.2 on one Mac over time; each
    // version had its own software key, so Overview listed "Claude" three times.
    let connector = Uuid::from_u128(40);
    let version = |key: &str, version: &str, host: &str| {
        let mut o = software(
            connector,
            &format!("device-{host}"),
            host,
            "claude",
            "Claude",
        );
        let app = o.software.as_mut().unwrap();
        app.key = key.into();
        app.version = Some(version.into());
        o
    };
    let rows = model::group(&estate(vec![
        version("k-2.1.317", "2.1.317", "mac-1"),
        version("k-2.1.321", "2.1.321", "mac-1"),
        version("k-5.1231.2", "5.1231.2", "mac-1"),
        software(connector, "device-mac-1", "mac-1", "chatgpt", "ChatGPT"),
    ]));
    let claude: Vec<_> = rows.iter().filter(|r| r.name == "Claude").collect();
    assert_eq!(claude.len(), 1, "{rows:#?}");
    assert_eq!(claude[0].ai_ids.len(), 3, "every version stays inspectable");
    assert_eq!(rows.iter().filter(|r| r.name == "ChatGPT").count(), 1);
    // Another device with the same product stays a separate row.
    let two_devices = model::group(&estate(vec![
        version("k-a", "2.1.317", "mac-1"),
        version("k-b", "2.1.317", "mac-2"),
    ]));
    assert_eq!(two_devices.len(), 2, "different devices stay separate");
}

#[test]
fn one_agent_on_one_device_is_one_row_whether_started_or_seen_running() {
    // F-022: Defender reported 275 Claude Code process starts and one network event on one Mac.
    // The starts folded into one row, the network sighting ("runs") made a second row.
    let connector = Uuid::from_u128(4);
    let start = |pid: u32| {
        let mut o = process(connector, "mangesh-mac", "Claude Code");
        o.agent.key = Some(format!("process-instance-{pid}"));
        o
    };
    let seen_running = {
        let mut o = process(connector, "mangesh-mac", "Claude Code");
        o.kind = ObservationKind::NetworkFlow;
        o.agent.key = Some("network-sighting".into());
        o
    };
    let rows = model::group(&estate(vec![start(1), start(2), seen_running.clone()]));
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(rows[0].ai_ids.len(), 3, "every instance stays inspectable");
    // A different tool on the same device stays its own row.
    let mut codex = seen_running.clone();
    codex.agent.key = Some("codex".into());
    codex.agent.name = Some("Codex".into());
    assert_eq!(model::group(&estate(vec![start(1), codex])).len(), 2);
    // Agents on a workload are not folded by name: two n8n agents may share a name.
    let on_workload = |key: &str| {
        let mut o = seen_running.clone();
        o.actor = tally_core::ActorObservation::default();
        o.workload.workload_key = Some("n8n-prod".into());
        o.workload.workload_name = Some("n8n-prod".into());
        o.agent.key = Some(key.into());
        o.agent.name = Some("Support bot".into());
        o
    };
    let workload_rows = model::group(&estate(vec![on_workload("wf-1"), on_workload("wf-2")]));
    assert_eq!(
        workload_rows
            .iter()
            .filter(|r| r.name == "Support bot")
            .count(),
        2,
        "{workload_rows:#?}"
    );
    assert!(
        workload_rows
            .iter()
            .filter(|r| r.name == "Support bot")
            .all(|r| r.category() == Category::Framework),
        "an agent on a cloud workload is a framework agent: {workload_rows:#?}"
    );
}

#[test]
fn route53_lookups_from_a_reported_instance_are_located_at_that_instance() {
    // F-012: records carried srcids.instance, yet rows read
    // "10.100.12.41 (source address, not a unique device)".
    let lookup = |instance: Option<&str>| {
        let mut o = crate::tests::usage_observation(ObservationKind::DnsQuery);
        o.installation_id = INSTALLATION;
        o.connector.connector_type = "aws_route53_resolver_v1".into();
        o.actor = tally_core::ActorObservation {
            source_ip: Some(IpAddress::parse("10.100.12.41").unwrap()),
            device_key: instance.map(str::to_owned),
            ..Default::default()
        };
        o.network.network_key = Some("vpc-key".into());
        o.cloud.scope_key = Some("scope-key".into());
        o.destination.host = Some(Hostname::parse("api.openai.com").unwrap());
        o
    };
    let rows = model::group(&estate(vec![lookup(Some("p1_instance_pseudonym"))]));
    let location = rows[0].location.as_ref().expect("location");
    assert_eq!(location.kind, "device", "{rows:#?}");
    assert_eq!(location.label, "AWS instance at 10.100.12.41");
    assert!(!location.label.contains("p1_instance_pseudonym"));
    // Without an instance the address stays an address, not a device.
    let rows = model::group(&estate(vec![lookup(None)]));
    assert_eq!(rows[0].location.as_ref().unwrap().kind, "source_address");
}

#[test]
fn same_ai_on_one_laptop_from_proxy_and_edr_today() {
    // F-009 (characterization only, no behaviour change): a proxy log and Defender report ChatGPT
    // on the same fully-qualified laptop. Pins today's behaviour so a later merge rule shows up as
    // a deliberate test change.
    let laptop = "nw-mbp-1008.corp.northwind.example";
    let proxy = |device_id: Option<&str>| {
        let mut o = network(
            Uuid::from_u128(80),
            "generic_proxy_logs_v1",
            laptop,
            "chatgpt.com",
        );
        o.actor.device_key = device_id.map(str::to_owned);
        o.network.network_key = Some("office".into());
        o
    };
    let mut edr = network(
        Uuid::from_u128(81),
        "microsoft_defender_edr_api_v1",
        laptop,
        "chatgpt.com",
    );
    edr.actor.device_key = Some("defender-device-id".into());
    for (case, proxy_device) in [
        ("proxy with device_id", Some("proxy-device-id")),
        ("proxy without device_id", None),
    ] {
        let rows = model::group(&estate(vec![proxy(proxy_device), edr.clone()]));
        let chatgpt: Vec<_> = rows.iter().filter(|r| r.name == "svc.openai.api").collect();
        // Today: two rows, one per source-scoped device, both labelled with the same hostname.
        assert_eq!(chatgpt.len(), 2, "{case}: {rows:#?}");
        let labels: Vec<_> = chatgpt
            .iter()
            .map(|r| r.location.as_ref().unwrap().label.to_lowercase())
            .collect();
        assert_eq!(labels[0], labels[1], "{case}");
        // Equal hostnames only nominate a fold; the resolver must confirm it (fold_candidates).
        assert!(
            !model::fold_candidates(&rows)
                .iter()
                .any(|(a, b)| { rows[*a].ai_kind == rows[*b].ai_kind }),
            "{case}: same-kind rows are never nominated today"
        );
    }
}

#[test]
fn managed_cloud_resources_say_what_they_are_and_stay_listed() {
    use tally_core::{CloudProviderService as S, CloudResourceKind as K};
    // F-025: Vertex endpoints and Azure deployments were all "Managed AI resource". Customer
    // display names are still not used; the label names the service, kind and region.
    let resource = |key: &str, service, kind, region: &str| {
        let mut o = crate::tests::usage_observation(ObservationKind::CloudResource);
        o.installation_id = INSTALLATION;
        o.connector.connector_type = "gcp_vertex_ai_inventory_api_v1".into();
        o.actor = tally_core::ActorObservation::default();
        o.destination = tally_core::DestinationObservation::default();
        o.service = tally_core::ServiceObservation::default();
        o.cloud.resource_key = Some(key.into());
        o.cloud.provider_service = Some(service);
        o.cloud.resource_kind = Some(kind);
        o.cloud.region = Some(region.into());
        o
    };
    let rows = model::group(&estate(vec![
        resource(
            "p1_endpoint_a",
            S::GcpVertexAi,
            K::InferenceEndpoint,
            "us-central1",
        ),
        resource(
            "p1_endpoint_b",
            S::GcpVertexAi,
            K::InferenceEndpoint,
            "us-central1",
        ),
        resource(
            "p1_deployment",
            S::AzureOpenai,
            K::ModelDeployment,
            "eastus2",
        ),
    ]));
    let mut names: Vec<_> = rows.iter().map(|r| r.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "Azure OpenAI deployment · eastus2",
            "Vertex AI endpoint · us-central1",
            "Vertex AI endpoint · us-central1"
        ],
        "{rows:#?}"
    );
    assert!(rows.iter().all(|r| !r.name.contains("p1_")));
}

#[test]
fn one_product_on_one_computer_is_one_item_in_the_group_it_belongs_to() {
    let rows = local_host_rows(&json!([
        {"type": "installed_application", "signature_id": "claude", "name": "Claude", "version": "1", "publisher": null, "bundle_id": "com.anthropic.claudefordesktop"},
        {"type": "running_process", "kind": "agent", "name": "Claude Desktop"},
        {"type": "installed_application", "signature_id": "claude-code", "name": "Claude Code", "version": null, "publisher": null, "bundle_id": null},
        {"type": "running_process", "kind": "agent", "name": "Claude Code"},
        {"type": "installed_application", "signature_id": "ollama", "name": "Ollama", "version": null, "publisher": null, "bundle_id": null},
        {"type": "extension", "host": "vscode", "extension_id": "anthropic.claude-code", "version": "2", "signature_id": "extension.anthropic.claude-code"},
        {"type": "extension", "host": "antigravity", "extension_id": "anthropic.claude-code", "version": "2", "signature_id": "extension.anthropic.claude-code"}
    ]));
    let pairs = model::same_device_pairs(&rows);
    let rows = model::fold(rows, &pairs);
    let named = |name: &str| rows.iter().filter(|r| r.name == name).collect::<Vec<_>>();
    let claude = named("Claude");
    assert_eq!(
        claude.len(),
        1,
        "the app and its process are one item: {rows:#?}"
    );
    assert_eq!(
        claude[0].category(),
        Category::Apps,
        "Claude Desktop is an AI app"
    );
    assert_eq!(claude[0].state(0), Some(EvidenceState::Running));
    assert!(named("Claude Desktop").is_empty());
    let code = named("Claude Code");
    assert_eq!(code.len(), 1);
    assert_eq!(code[0].category(), Category::Coding);
    assert_eq!(named("Ollama")[0].category(), Category::Models);
    let extensions: Vec<_> = rows
        .iter()
        .filter(|r| r.name.contains("extension"))
        .collect();
    assert_eq!(
        extensions.len(),
        2,
        "one extension in two editors stays two items: {extensions:#?}"
    );
    assert!(extensions.iter().all(|r| r.category() == Category::Coding));
}

#[test]
fn mcp_servers_removed_from_settings_leave_once_the_scan_read_everything() {
    let rows = local_host_rows(&json!([
        {"type": "mcp_server", "client": "cursor", "server_name": "files", "transport": "stdio", "package": "@modelcontextprotocol/server-filesystem", "remote_host": null}
    ]));
    let source = rows[0].evidence[0].connector_id;
    let seen = rows[0].evidence[0].last_seen;
    let latest = std::collections::HashMap::from([(source, seen + 60_000)]);
    let mut kept = rows.clone();
    model::drop_removed_mcp(&mut kept, &latest, &std::collections::HashSet::new());
    assert_eq!(
        kept.len(),
        rows.len(),
        "kept while the MCP settings could not all be read"
    );
    let complete = std::collections::HashSet::from([source]);
    let mut current = rows.clone();
    model::drop_removed_mcp(
        &mut current,
        &std::collections::HashMap::from([(source, seen)]),
        &complete,
    );
    assert_eq!(current.len(), rows.len(), "still in the latest scan");
    let mut removed = rows;
    model::drop_removed_mcp(&mut removed, &latest, &complete);
    assert!(
        removed.iter().all(|r| r.surface != Surface::Mcp),
        "gone from the latest complete scan"
    );
}
