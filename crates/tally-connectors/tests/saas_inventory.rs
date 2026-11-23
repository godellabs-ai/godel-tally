use chrono::Utc;
use serde_json::{Value, json};
use tally_connectors::{Cursor, PseudonymizationKey, VendorImportConfig, saas_inventory};
use tally_core::{SaasInventoryEvidence, SaasInventoryProvider, SaasInventoryRecord};
use uuid::Uuid;

fn config() -> VendorImportConfig {
    VendorImportConfig {
        installation_id: Uuid::now_v7(),
        connector_instance_id: Uuid::now_v7(),
        implementation_version: "test".into(),
        source_lineage_id: None,
        received_at: Utc::now(),
        checkpoint: Cursor("test".into()),
        pseudonymization_key: PseudonymizationKey::new(&[7; 32]).unwrap(),
    }
}
fn fixture() -> Value {
    json!({"provider":"generic","tenant_id":"corp","observed_at":Utc::now(),"run_id":Uuid::now_v7(),"sequence":0,"previous_digest":null,"status":"complete","completed_traversals":[],"pages":[{"dataset":"seats","scope_kind":"tenant","scope_id":"tenant","page_number":0,"previous_digest":null,"source_page_key":"a".repeat(64),"final_page":true,"status":"complete","examined":1,"records":[{"type":"seat_assignment","id":"seat-1","app":{"id":"copilot","name":"GitHub Copilot","domains":[]},"subject":{"kind":"user","id":"user-7","email":"Person@example.com","label":"Person"},"plan":"business","status":"assigned","pending_cancellation_date":"2030-01-01"}]}]})
}
fn normalize(
    input: &Value,
    config: &VendorImportConfig,
) -> Result<tally_connectors::VendorImportOutcome, tally_connectors::VendorImportError> {
    saas_inventory::import_json(
        &serde_json::to_vec(input).unwrap(),
        SaasInventoryProvider::Generic,
        config,
    )
}
#[test]
fn seats_are_scoped_associations_and_never_usage() {
    let input = fixture();
    let config = config();
    let out = normalize(&input, &config).unwrap();
    assert_eq!(out.batch.observations.len(), 3);
    let row = out
        .batch
        .observations
        .iter()
        .find(|o| o.saas_inventory.as_ref().unwrap().entity_key.is_some())
        .unwrap();
    let p = row.saas_inventory.as_ref().unwrap();
    assert!(p.valid_for(row));
    assert!(row.actor.is_empty());
    assert!(row.agent.is_empty());
    assert!(row.network.is_empty());
    assert!(!row.service.ai_request);
    let SaasInventoryEvidence::Record(SaasInventoryRecord::SeatAssignment {
        subject,
        pending_cancellation_date,
        ..
    }) = &p.evidence
    else {
        panic!("seat")
    };
    assert_eq!(
        subject.identity.as_ref().unwrap().email.as_deref(),
        Some("person@example.com")
    );
    assert!(pending_cancellation_date.is_some());
    assert_eq!(
        out.batch.receipt.canonical_digest,
        normalize(&input, &config)
            .unwrap()
            .batch
            .receipt
            .canonical_digest
    );
    let mut other = config.clone();
    other.connector_instance_id = Uuid::now_v7();
    let different = normalize(&input, &other).unwrap();
    assert_ne!(
        p.entity_key,
        different
            .batch
            .observations
            .iter()
            .find_map(|o| o.saas_inventory.as_ref().filter(|p| p.entity_key.is_some()))
            .unwrap()
            .entity_key
    );
    let checkpoint = saas_inventory::import_checkpoint(&out.batch.observations).unwrap();
    assert_eq!(checkpoint.next_sequence, 1);
    assert_eq!(checkpoint.scopes[0].next_page, 1);
}
#[test]
fn inventory_rejects_untrusted_content_invalid_status_and_false_completeness() {
    let config = config();
    for mutate in [
        |v: &mut Value| v["pages"][0]["records"][0]["prompt"] = json!("do not retain"),
        |v: &mut Value| v["pages"][0]["records"][0]["status"] = json!("installed"),
        |v: &mut Value| v["pages"][0]["status"] = json!("access_denied"),
        |v: &mut Value| v["pages"][0]["examined"] = json!(0),
        |v: &mut Value| v["pages"][0]["source_page_key"] = json!("https://private/token"),
        |v: &mut Value| v["pages"][0]["records"][0]["subject"]["id"] = json!("https://token"),
        |v: &mut Value| {
            v["completed_traversals"] = json!([{"dataset":"applications","scope_kind":"group"}]);
        },
    ] {
        let mut value = fixture();
        mutate(&mut value);
        assert!(normalize(&value, &config).is_err());
    }
    let mut too_many = fixture();
    too_many["pages"][0]["records"] = json!(vec![too_many["pages"][0]["records"][0].clone(); 501]);
    too_many["pages"][0]["examined"] = json!(501);
    assert!(normalize(&too_many, &config).is_err());
    let mut ordinary = fixture();
    ordinary["pages"][0]["records"][0]["app"]["name"] = json!("Spreadsheet");
    let out = normalize(&ordinary, &config).unwrap();
    assert_eq!(out.batch.observations.len(), 2);
    assert_eq!(out.stats.ignored, 1);
    let mut wrong_dataset = ordinary.clone();
    wrong_dataset["pages"][0]["dataset"] = json!("applications");
    assert!(normalize(&wrong_dataset, &config).is_err());
    assert!(
        !serde_json::to_string(&out.batch.observations)
            .unwrap()
            .contains("Spreadsheet")
    );
}

#[test]
fn installations_require_their_scope_subject_and_managed_agents_are_configuration() {
    let config = config();
    let mut value = fixture();
    value["pages"][0]["dataset"] = json!("applications");
    value["pages"][0]["scope_kind"] = json!("group");
    value["pages"][0]["scope_id"] = json!("team-1");
    value["pages"][0]["records"] = json!([{"type":"application_installation","id":"install-1","app":{"id":"chatgpt","name":"ChatGPT"},"status":"installed"}]);
    assert!(normalize(&value, &config).is_err());
    value["pages"][0]["records"][0]["subject"] = json!({"kind":"group","id":"team-1"});
    let installed = normalize(&value, &config).unwrap();
    let row = installed
        .batch
        .observations
        .iter()
        .find(|o| o.saas_inventory.as_ref().unwrap().entity_key.is_some())
        .unwrap();
    assert!(row.actor.is_empty());
    let mut inconsistent = row.clone();
    inconsistent.saas.application_key = Some(format!("p1_{}", "f".repeat(64)));
    assert!(
        !inconsistent
            .saas_inventory
            .as_ref()
            .unwrap()
            .valid_for(&inconsistent)
    );
    value["pages"][0]["records"][0]["subject"]["id"] = json!("another-team");
    assert!(normalize(&value, &config).is_err());
    value["pages"][0]["dataset"] = json!("managed_agents");
    value["pages"][0]["scope_kind"] = json!("tenant");
    value["pages"][0]["scope_id"] = json!("tenant");
    value["pages"][0]["records"] = json!([{"type":"managed_agent","id":"agent-1","name":"Helpdesk assistant","app":{"id":"internal","name":"Internal assistant","domains":["api.openai.com"]},"kind":"assistant","status":"configured","configured_model":"gpt-5"}]);
    let managed = normalize(&value, &config).unwrap();
    let row = managed
        .batch
        .observations
        .iter()
        .find(|o| o.saas_inventory.as_ref().unwrap().entity_key.is_some())
        .unwrap();
    assert!(row.service.is_empty());
    assert!(row.agent.is_empty());
    assert!(row.process.is_empty());
    let mut mixed = row.clone();
    mixed.service.ai_request = true;
    assert!(!mixed.saas_inventory.as_ref().unwrap().valid_for(&mixed));
}

#[test]
fn github_application_aliases_are_exact_candidates_and_organizations_are_not_urls() {
    for (name, expected) in [
        ("chatgpt-codex-connector", Some("openai")),
        ("coderabbitai", Some("coderabbit")),
        ("sourcery-ai", Some("sourcery")),
        ("my-coderabbitai-copy", None),
        ("github-actions", None),
    ] {
        let app = saas_inventory::SourceApplication {
            id: "1".into(),
            name: name.into(),
            publisher: None,
            version: None,
            domains: vec![],
        };
        assert_eq!(saas_inventory::identify(&app).map(|(id, _)| id), expected);
    }
    for org in ["example-org", "Example", "org123"] {
        assert!(saas_inventory::valid_github_organization(org));
    }
    for org in [
        "",
        "../example",
        "https://github.com/example",
        "-example",
        "example-",
        "example--org",
    ] {
        assert!(!saas_inventory::valid_github_organization(org));
    }
}

#[test]
fn agentcore_runtime_identity_stays_account_and_region_scoped() {
    let mut input = fixture();
    input["provider"] = json!("aws_agent_core");
    input["tenant_id"] = json!("123456789012");
    input["pages"][0]["dataset"] = json!("managed_agents");
    input["pages"][0]["scope_id"] = json!("runtimes:us-east-1");
    input["pages"][0]["records"] = json!([{"type":"managed_agent","id":"arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/Runtime_0-0123456789","name":"Runtime_0","app":{"id":"amazon_bedrock_agentcore","name":"Amazon Bedrock AgentCore","domains":[]},"kind":"agent_runtime","status":"configured","updated_at":"2026-10-01T10:00:00Z"}]);
    let config = config();
    let import = |v: &Value| {
        saas_inventory::import_json(
            &serde_json::to_vec(v).unwrap(),
            SaasInventoryProvider::AwsAgentCore,
            &config,
        )
    };
    let out = import(&input).unwrap();
    let record = out
        .batch
        .observations
        .iter()
        .find_map(|o| o.saas_inventory.as_ref().filter(|p| p.entity_key.is_some()))
        .unwrap();
    assert!(out.batch.observations.iter().all(|o| o.actor.is_empty()
        && o.cloud.is_empty()
        && o.mcp.is_none()
        && !o.service.ai_request));
    let mut second_source = config.clone();
    second_source.connector_instance_id = Uuid::now_v7();
    let same = saas_inventory::import_json(
        &serde_json::to_vec(&input).unwrap(),
        SaasInventoryProvider::AwsAgentCore,
        &second_source,
    )
    .unwrap();
    assert!(
        same.batch
            .observations
            .iter()
            .filter_map(|o| o.saas_inventory.as_ref())
            .any(|p| p.entity_key == record.entity_key)
    );
    let mut foreign = input.clone();
    foreign["tenant_id"] = json!("999999999999");
    assert!(import(&foreign).is_err());
    foreign["pages"][0]["records"][0]["id"] =
        json!("arn:aws:bedrock-agentcore:us-east-1:999999999999:runtime/Runtime_0-0123456789");
    let other = import(&foreign).unwrap();
    assert!(
        other
            .batch
            .observations
            .iter()
            .filter_map(|o| o.saas_inventory.as_ref())
            .all(|p| p.entity_key != record.entity_key)
    );
    for field in ["configured_model", "kind", "status"] {
        let mut invalid = input.clone();
        invalid["pages"][0]["records"][0][field] = json!(if field == "configured_model" {
            "gpt-5"
        } else if field == "kind" {
            "agent"
        } else {
            "installed"
        });
        assert!(import(&invalid).is_err());
    }
    for region in [
        "us-east-1.evil",
        "us-gov-west-1",
        "cn-north-1",
        "../us-east-1",
        "us-east-0",
    ] {
        assert!(!saas_inventory::valid_agentcore_region(region));
    }
}

#[test]
fn vertex_runtime_identity_stays_project_and_region_scoped() {
    let mut input = fixture();
    input["provider"] = json!("vertex_agent_engine");
    input["tenant_id"] = json!("123456789012");
    input["pages"][0]["dataset"] = json!("managed_agents");
    input["pages"][0]["scope_id"] = json!("reasoning-engines:us-central1");
    input["pages"][0]["records"] = json!([{"type":"managed_agent","id":"projects/123456789012/locations/us-central1/reasoningEngines/123456789","name":"Runtime_0","app":{"id":"google_vertex_agent_engine","name":"Google Vertex AI Agent Engine","domains":[]},"kind":"agent_runtime","status":"configured","updated_at":"2026-10-01T10:00:00Z"}]);
    let config = config();
    let import = |v: &Value| {
        saas_inventory::import_json(
            &serde_json::to_vec(v).unwrap(),
            SaasInventoryProvider::VertexAgentEngine,
            &config,
        )
    };
    let out = import(&input).unwrap();
    let record = out
        .batch
        .observations
        .iter()
        .find_map(|o| o.saas_inventory.as_ref().filter(|p| p.entity_key.is_some()))
        .unwrap();
    assert!(out.batch.observations.iter().all(|o| o.actor.is_empty()
        && o.cloud.is_empty()
        && o.mcp.is_none()
        && !o.service.ai_request));
    let mut second_source = config.clone();
    second_source.connector_instance_id = Uuid::now_v7();
    let same = saas_inventory::import_json(
        &serde_json::to_vec(&input).unwrap(),
        SaasInventoryProvider::VertexAgentEngine,
        &second_source,
    )
    .unwrap();
    assert!(
        same.batch
            .observations
            .iter()
            .filter_map(|o| o.saas_inventory.as_ref())
            .any(|p| p.entity_key == record.entity_key)
    );
    let mut foreign = input.clone();
    foreign["tenant_id"] = json!("999999999999");
    assert!(import(&foreign).is_err());
    foreign["pages"][0]["records"][0]["id"] =
        json!("projects/999999999999/locations/us-central1/reasoningEngines/123456789");
    let other = import(&foreign).unwrap();
    assert!(
        other
            .batch
            .observations
            .iter()
            .filter_map(|o| o.saas_inventory.as_ref())
            .all(|p| p.entity_key != record.entity_key)
    );
    for field in ["configured_model", "kind", "status"] {
        let mut invalid = input.clone();
        invalid["pages"][0]["records"][0][field] = json!(if field == "configured_model" {
            "gpt-5"
        } else if field == "kind" {
            "agent"
        } else {
            "installed"
        });
        assert!(import(&invalid).is_err());
    }
    for region in [
        "us-east-1.evil",
        "us-gov-west-1",
        "cn-north-1",
        "../us-east-1",
        "us-east-0",
    ] {
        assert!(!saas_inventory::valid_vertex_region(region));
    }
}

#[test]
fn ai_meeting_notetakers_and_copilot_teams_apps_are_candidates_and_lookalikes_are_not() {
    // F-026: a Teams tenant with Fireflies AI and Copilot installed matched 0 of 337 apps.
    // F-020: Otter.ai is in the software signatures but not in the OAuth/SaaS ones.
    for (name, domains, expected) in [
        ("Fireflies AI", vec![], Some("fireflies")),
        ("Fireflies.ai", vec![], Some("fireflies")),
        ("Fireflies.ai Notetaker", vec![], Some("fireflies")),
        ("Copilot", vec![], Some("microsoft_copilot")),
        ("Microsoft 365 Copilot", vec![], Some("microsoft_copilot")),
        ("Otter.ai", vec![], Some("otter")),
        ("Meeting notes", vec!["otter.ai"], Some("otter")),
        ("Meeting notes", vec!["app.fireflies.ai"], Some("fireflies")),
        // Similar names and lookalike domains stay unmatched.
        ("Fireflies Event Planner", vec![], None),
        ("Copilot Expense Tracker", vec![], None),
        ("Otterbox", vec![], None),
        ("Planner", vec![], None),
        ("Polls", vec![], None),
        ("Meeting notes", vec!["notter.ai"], None),
        ("Meeting notes", vec!["otter.ai.example.test"], None),
    ] {
        let app = saas_inventory::SourceApplication {
            id: "7c2b6f3e-0000-4000-8000-000000000001".into(),
            name: name.into(),
            publisher: None,
            version: None,
            domains: domains.into_iter().map(str::to_owned).collect(),
        };
        assert_eq!(
            saas_inventory::identify(&app).map(|(id, _)| id),
            expected,
            "{name}"
        );
    }
}

#[test]
fn a_failed_agentcore_runtime_is_imported_as_failed() {
    // F-019: AgentCore runtimes in CREATE_FAILED are imported with status "failed".
    let mut input = fixture();
    input["provider"] = json!("aws_agent_core");
    input["tenant_id"] = json!("123456789012");
    input["pages"][0]["dataset"] = json!("managed_agents");
    input["pages"][0]["scope_id"] = json!("runtimes:us-east-1");
    input["pages"][0]["records"] = json!([{"type":"managed_agent","id":"arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/Runtime_0-0123456789","name":"Runtime_0","app":{"id":"amazon_bedrock_agentcore","name":"Amazon Bedrock AgentCore","domains":[]},"kind":"agent_runtime","status":"failed","updated_at":"2026-10-01T10:00:00Z"}]);
    let out = saas_inventory::import_json(
        &serde_json::to_vec(&input).unwrap(),
        SaasInventoryProvider::AwsAgentCore,
        &config(),
    )
    .expect("a failed runtime is valid inventory");
    let serialized = serde_json::to_string(&out.batch.observations).unwrap();
    assert!(serialized.contains("\"status\":\"failed\""), "{serialized}");
    // Unknown statuses are still refused.
    input["pages"][0]["records"][0]["status"] = json!("exploded");
    assert!(
        saas_inventory::import_json(
            &serde_json::to_vec(&input).unwrap(),
            SaasInventoryProvider::AwsAgentCore,
            &config(),
        )
        .is_err()
    );
}
