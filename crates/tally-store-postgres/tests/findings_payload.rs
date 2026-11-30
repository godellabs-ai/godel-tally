//! A findings page carries a bounded amount of evidence per finding; the full lists come from the
//! single-finding read (BUG-074).
use chrono::Utc;
use tally_store_postgres::{
    DestinationIdentity, EndpointIdentity, FindingEvidenceKind, ObservedUsage, PostgresStore,
};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires TALLY_DISPOSABLE_POSTGRES_URL pointing to a fresh database"]
async fn findings_page_bounds_nested_lists_and_detail_returns_them_all() {
    let url = std::env::var("TALLY_DISPOSABLE_POSTGRES_URL").unwrap();
    let store = PostgresStore::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let installation_id = store
        .get_or_create_installation_identity()
        .await
        .unwrap()
        .installation_id;
    let connector_instance_id = Uuid::now_v7();
    store
        .register_connector(
            installation_id,
            connector_instance_id,
            &tally_connectors::litellm_model_groups_api_descriptor(),
        )
        .await
        .unwrap();
    let mut finding_id = None;
    let mut usages = Vec::new();
    for host in 0..60 {
        let usage = ObservedUsage {
            activity: None,
            observation_id: Uuid::now_v7(),
            installation_id,
            provider_key: "openai".to_owned(),
            provider_name: "OpenAI".to_owned(),
            provider_category: "direct_provider".to_owned(),
            provider_country_code: Some("US".to_owned()),
            provider_catalogued: true,
            model_reference: Some("gpt-4.1".to_owned()),
            observed_at: Utc::now(),
            connector_instance_id,
            evidence_kind: FindingEvidenceKind::AiUsage,
            counts_as_usage: true,
            endpoints: vec![EndpointIdentity {
                kind: "hostname".to_owned(),
                value: format!("laptop-{host:02}.local"),
                role: "source".to_owned(),
                port: None,
            }],
            destinations: vec![DestinationIdentity {
                kind: "hostname".to_owned(),
                value: "api.openai.com".to_owned(),
                port: Some(443),
            }],
            workloads: Vec::new(),
            user_identity: None,
            request_client: None,
        };
        finding_id = Some(store.record_usage(&usage).await.unwrap());
        usages.push(usage);
    }
    let finding_id = finding_id.unwrap();

    assert_eq!(store.record_usages(&usages).await.unwrap(), 1);
    assert_eq!(
        store
            .governance_finding(finding_id)
            .await
            .unwrap()
            .unwrap()
            .usage_count,
        60
    );
    usages[0].counts_as_usage = false;
    assert_eq!(store.record_usages(&usages).await.unwrap(), 1);
    usages[0].counts_as_usage = true;
    assert_eq!(store.record_usages(&usages).await.unwrap(), 1);

    let (page, _) = store.list_governance_findings_page(10, 0).await.unwrap();
    let summary = page.iter().find(|f| f.finding_id == finding_id).unwrap();
    assert_eq!(
        summary.usage_count, 59,
        "replay preserves the evidence downgrade"
    );
    assert_eq!(summary.endpoints.len(), 25, "page lists are bounded");
    assert_eq!(summary.endpoints_total, 60, "the total stays exact");
    assert_eq!(summary.destinations_total, 1);

    let full = store.governance_finding(finding_id).await.unwrap().unwrap();
    assert_eq!(full.endpoints.len(), 60);
    assert_eq!(full.endpoints_total, 60);
    assert!(
        store
            .governance_finding(Uuid::now_v7())
            .await
            .unwrap()
            .is_none()
    );
}
