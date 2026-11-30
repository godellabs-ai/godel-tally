use serde_json::{Value, json};
use tally_connectors::{Cursor, PseudonymizationKey, VendorImportConfig, oauth};
use tally_core::{OAuthEvidence, OAuthProvider};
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
fn app() -> Value {
    json!({"id":"11111111-1111-4111-8111-111111111111","client_id":"22222222-2222-4222-8222-222222222222","name":"ChatGPT","publisher":"OpenAI","enabled":true,"domains":["openai.com"]})
}
fn input() -> Value {
    json!({"provider":"entra","tenant_id":"33333333-3333-4333-8333-333333333333","observed_at":"2026-10-28T12:00:00Z","datasets":[
        {"dataset":"service_principals","scope_id":"tenant","status":"complete","examined":1,"records":[{"type":"application","app":app()}],"window_start":null,"window_end":null},
        {"dataset":"delegated_grants","scope_id":app()["id"],"status":"complete","examined":1,"records":[{"type":"grant","app":app(),"grant":{"id":"grant-1","principal":{"kind":"user","id":"44444444-4444-4444-8444-444444444444","email":"person@example.test"},"resource_id":"55555555-5555-4555-8555-555555555555","permissions":["User.Read","Files.Read"],"revoked_at":null}}],"window_start":null,"window_end":null}
    ]})
}
fn import_provider(
    input: &Value,
    provider: OAuthProvider,
    config: &VendorImportConfig,
) -> Result<tally_connectors::VendorImportOutcome, tally_connectors::VendorImportError> {
    let collection: oauth::Collection = serde_json::from_value(input.clone())
        .map_err(|_| tally_connectors::VendorImportError::MalformedRecord { row: 1 })?;
    oauth::import_json(
        &serde_json::to_vec(&oauth::PagedCollection::single(collection)).unwrap(),
        provider,
        config,
    )
}
fn import(
    input: &Value,
) -> Result<tally_connectors::VendorImportOutcome, tally_connectors::VendorImportError> {
    import_provider(input, OAuthProvider::Entra, &config())
}
#[test]
fn scoped_typed_grants_never_become_usage_or_request_actors() {
    let source = input();
    let result = import(&source).unwrap();
    assert_eq!(result.batch.observations.len(), 5);
    let grant = result
        .batch
        .observations
        .iter()
        .find(|o| matches!(o.oauth.as_ref().unwrap().evidence, OAuthEvidence::Grant(_)))
        .unwrap();
    assert!(grant.actor.identity.is_none());
    assert!(grant.service.declared_model_id.is_none());
    assert!(!grant.service.ai_request);
    assert!(grant.agent.key.is_none());
    assert!(grant.saas.sanction_status.is_none());
    let payload = grant.oauth.as_ref().unwrap();
    let parent = payload.parent_application.as_ref().unwrap();
    let application = result
        .batch
        .observations
        .iter()
        .find_map(|o| {
            o.oauth
                .as_ref()
                .filter(|p| matches!(p.evidence, OAuthEvidence::Application))
        })
        .unwrap();
    assert_eq!(
        parent.entity_key,
        application.entity_key.as_ref().unwrap().as_str()
    );
    assert_eq!(parent.scope_key, application.scope_key);
    assert_eq!(
        result.batch.receipt.canonical_digest,
        import(&source).unwrap().batch.receipt.canonical_digest
    );
    let mut other = source.clone();
    other["tenant_id"] = json!("66666666-6666-4666-8666-666666666666");
    let other = import(&other).unwrap();
    let other_grant = other
        .batch
        .observations
        .iter()
        .find(|o| matches!(o.oauth.as_ref().unwrap().evidence, OAuthEvidence::Grant(_)))
        .unwrap();
    assert_ne!(grant.saas.application_key, other_grant.saas.application_key);
}
#[test]
fn failed_or_mismatched_scopes_and_raw_secrets_cannot_publish_membership() {
    for change in 0..5 {
        let mut source = input();
        match change {
            0 => source["datasets"][1]["status"] = json!("access_denied"),
            1 => source["datasets"][1]["scope_id"] = json!("wrong-app"),
            2 => {
                source["datasets"][1]["records"][0]["grant"]["principal"]["kind"] =
                    json!("service_principal");
            }
            3 => {
                source["datasets"][0]["records"][0]["app"]["client_secret"] =
                    json!("SECRET-CANARY");
            }
            _ => {
                source["datasets"][1]["records"][0]["grant"]["principal"]["id"] =
                    json!("not-native-uuid");
            }
        }
        assert!(import(&source).is_err(), "case {change}");
    }
    let mut source = input();
    source["datasets"][1]["records"] = json!([]);
    source["datasets"][1]["status"] = json!("access_denied");
    let result = import(&source).unwrap();
    assert_eq!(result.batch.observations.len(), 4);
}
#[test]
fn domain_identification_is_specific_and_never_shared_vendor_or_lookalike() {
    let mut source: oauth::SourceApplication = serde_json::from_value(app()).unwrap();
    source.name = "Unrelated CANARY".into();
    for domain in [
        "notopenai.com",
        "openai.com.evil.test",
        "microsoft.com",
        "google.com",
        "github.com",
    ] {
        source.domains = vec![domain.into()];
        assert!(oauth::identify(&source).is_none());
    }
    source.domains = vec!["api.smith.langchain.com".into()];
    assert_eq!(oauth::identify(&source).unwrap().0, "langsmith");
    source.domains = vec!["API.OPENAI.COM.".into()];
    assert_eq!(oauth::identify(&source).unwrap().0, "openai");
    // F-020: an Entra app registration for Otter.ai, by name or by its homepage domain.
    source.domains = vec![];
    source.name = "Otter.ai".into();
    assert_eq!(oauth::identify(&source).unwrap().0, "otter");
    source.name = "Unrelated CANARY".into();
    source.domains = vec!["otter.ai".into()];
    assert_eq!(oauth::identify(&source).unwrap().0, "otter");
    source.domains = vec!["notter.ai".into()];
    assert!(oauth::identify(&source).is_none());
}
#[test]
fn authentication_is_bounded_and_replay_keeps_source_event_identity() {
    let mut source = input();
    source["datasets"][1] = json!({"dataset":"user_sign_ins","scope_id":app()["client_id"],"status":"complete","examined":1,"window_start":"2026-10-28T11:00:00Z","window_end":"2026-10-28T12:00:00Z","records":[{"type":"sign_in","app":app(),"sign_in":{"id":"signin-one","principal":{"kind":"user","id":"44444444-4444-4444-8444-444444444444","email":"person@example.test"},"resource_id":null,"at":"2026-10-28T11:30:00Z","succeeded":false,"error_code":50076}}]});
    let result = import(&source).unwrap();
    let event = result
        .batch
        .observations
        .iter()
        .find(|o| o.kind == tally_core::ObservationKind::OAuthSignIn)
        .unwrap();
    assert!(event.actor.identity.is_some());
    assert!(!event.service.ai_request);
    assert_eq!(serde_json::to_value(event.kind).unwrap(), "oauth_sign_in");
    source["datasets"][1]["records"][0]["app"]["publisher"] = json!("Changed publisher label");
    source["observed_at"] = json!("2026-10-28T12:01:00Z");
    assert_eq!(
        event.observation_id,
        import(&source)
            .unwrap()
            .batch
            .observations
            .iter()
            .find(|o| o.kind == tally_core::ObservationKind::OAuthSignIn)
            .unwrap()
            .observation_id
    );
    source["datasets"][1]["records"][0]["sign_in"]["at"] = json!("2026-10-28T10:00:00Z");
    assert!(import(&source).is_err());
}

#[test]
fn native_uuid_case_does_not_split_tenant_or_principal_identity() {
    let mut source = input();
    source["tenant_id"] = json!("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
    let canonical = import(&source).unwrap();
    source["tenant_id"] = json!("AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE");
    let upper = import(&source).unwrap();
    assert_eq!(
        canonical.batch.receipt.canonical_digest,
        upper.batch.receipt.canonical_digest
    );
}

#[test]
fn google_configuration_rejects_foreign_token_origins_and_ambiguous_customer_aliases() {
    let mut credentials = json!({"type":"service_account","token_uri":"https://oauth2.googleapis.com/token","client_email":"collector@project.iam.gserviceaccount.com","private_key":"-----BEGIN PRIVATE KEY-----\nfixture","private_key_id":"key-1"});
    assert!(oauth::valid_google_configuration(
        "Ccustomer",
        "admin@example.test",
        &credentials.to_string()
    ));
    assert!(!oauth::valid_google_configuration(
        "my_customer",
        "admin@example.test",
        &credentials.to_string()
    ));
    credentials["token_uri"] = json!("https://attacker.example/token");
    assert!(!oauth::valid_google_configuration(
        "Ccustomer",
        "admin@example.test",
        &credentials.to_string()
    ));
}

#[test]
fn google_per_user_grants_require_the_native_scope_and_do_not_invent_resource_ids() {
    let mut source = input();
    source["provider"] = json!("google_workspace");
    source["tenant_id"] = json!("Ccustomer");
    source["datasets"][0]["dataset"] = json!("client_applications");
    source["datasets"][1]["dataset"] = json!("user_grants");
    source["datasets"][1]["scope_id"] =
        source["datasets"][1]["records"][0]["grant"]["principal"]["id"].clone();
    source["datasets"][1]["records"][0]["grant"]["resource_id"] = Value::Null;
    let result = import_provider(&source, OAuthProvider::GoogleWorkspace, &config()).unwrap();
    let grant = result
        .batch
        .observations
        .iter()
        .find_map(|o| match &o.oauth.as_ref().unwrap().evidence {
            OAuthEvidence::Grant(g) => Some(g),
            _ => None,
        })
        .unwrap();
    assert!(grant.resource_id.is_none());
    assert!(
        result
            .batch
            .observations
            .iter()
            .all(|o| o.actor.identity.is_none() && !o.service.ai_request)
    );
    source["datasets"][1]["scope_id"] = json!("someone-else");
    assert!(import_provider(&source, OAuthProvider::GoogleWorkspace, &config()).is_err());
}

#[test]
fn okta_native_app_ids_never_alias_clients_and_non_oauth_cannot_claim_grants() {
    let native =
        json!({"id":"same-id","client_id":null,"protocol":"saml2","name":"ChatGPT","enabled":true});
    let client = json!({"id":"oidc-app","client_id":"same-id","protocol":"open_id_connect","name":"ChatGPT","enabled":true});
    let source = json!({"provider":"okta","tenant_id":"https://fixture.okta.com","observed_at":config().received_at,"datasets":[{"dataset":"application_registrations","scope_id":"tenant","status":"complete","examined":2,"records":[{"type":"application","app":native},{"type":"application","app":client}]}]});
    let import_okta = |value: &Value| import_provider(value, OAuthProvider::Okta, &config());
    let result = import_okta(&source).unwrap();
    let keys: Vec<_> = result
        .batch
        .observations
        .iter()
        .filter(|o| {
            matches!(
                o.oauth.as_ref().unwrap().evidence,
                OAuthEvidence::Application
            )
        })
        .map(|o| o.saas.application_key.as_ref().expect("application key"))
        .collect();
    assert_eq!(keys.len(), 2);
    assert_ne!(keys[0], keys[1]);
    let mut invalid = source.clone();
    invalid["datasets"][0]["records"][0]["app"]["client_id"] = json!("invented");
    assert!(import_okta(&invalid).is_err());
    let mut invalid = source.clone();
    invalid["datasets"][0]["records"][0]["app"]["protocol"] = Value::Null;
    assert!(import_okta(&invalid).is_err());
    let mut invalid = source;
    invalid["datasets"][0] = json!({"dataset":"application_grants","scope_id":"same-id","status":"complete","examined":1,"records":[{"type":"grant","app":native,"grant":{"id":"grant","principal":{"kind":"user","id":"user","email":null},"permissions":["openid"],"resource_id":"https://fixture.okta.com"}}]});
    assert!(import_okta(&invalid).is_err());
}
#[test]
fn okta_origin_validation_excludes_custom_and_lookalike_destinations() {
    for origin in [
        "https://example.okta.com/",
        "https://example.oktapreview.com",
        "https://example.okta-emea.com",
    ] {
        assert!(oauth::okta_origin(origin).is_some());
    }
    for origin in [
        "http://example.okta.com",
        "https://example.okta.com.attacker.test",
        "https://okta.com",
        "https://example.okta.com:444",
        "https://example.okta.com/api/v1/apps",
        "https://key@example.okta.com",
        "https://example.okta.com?token=x",
        "https://127.0.0.1",
        "https://custom.example.com",
        "https://evil.nested.okta.com",
    ] {
        assert!(oauth::okta_origin(origin).is_none(), "{origin}");
    }
    assert_eq!(
        serde_json::to_value(tally_core::ApplicationProtocol::OAuth2).unwrap(),
        json!("oauth2")
    );
}

#[test]
fn paged_contract_rejects_invalid_chains_roles_and_oversized_pages() {
    let source: oauth::Collection = serde_json::from_value(input()).unwrap();
    let page = serde_json::to_value(oauth::PagedCollection::single(source)).unwrap();
    for (path, value) in [
        (vec!["sequence"], json!(1)),
        (vec!["previous_digest"], json!("a".repeat(64))),
        (vec!["run_id"], json!(uuid::Uuid::nil())),
        (vec!["pages", "0", "page_number"], json!(1)),
        (vec!["pages", "0", "scope_role"], json!("principal")),
        (
            vec!["pages", "0", "source_page_key"],
            json!("raw-provider-cursor"),
        ),
    ] {
        let mut invalid = page.clone();
        let mut slot = &mut invalid;
        for part in path {
            slot = if let Ok(index) = part.parse::<usize>() {
                &mut slot[index]
            } else {
                &mut slot[part]
            };
        }
        *slot = value;
        assert!(
            oauth::import_json(
                &serde_json::to_vec(&invalid).unwrap(),
                OAuthProvider::Entra,
                &config()
            )
            .is_err()
        );
    }
    let mut oversized = page.clone();
    let row = oversized["pages"][0]["collection"]["records"][0].clone();
    oversized["pages"][0]["collection"]["records"] = json!(vec![row; 501]);
    oversized["pages"][0]["collection"]["examined"] = json!(501);
    assert!(
        oauth::import_json(
            &serde_json::to_vec(&oversized).unwrap(),
            OAuthProvider::Entra,
            &config()
        )
        .is_err()
    );
    // Only the paged wire contract is accepted. Retained older evidence remains readable separately.
    assert!(
        oauth::import_json(
            &serde_json::to_vec(&input()).unwrap(),
            OAuthProvider::Entra,
            &config()
        )
        .is_err()
    );
}
