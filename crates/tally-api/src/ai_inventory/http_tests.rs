//! Real `PostgreSQL` acceptance for the AI inventory read API (in-memory observations).
use std::sync::Arc;

use axum::{body::Body, http::Request};
use serde_json::Value;
use tally_config::SecretCipher;
use tally_core::{Hostname, IdentityObservation, Observation, ObservationKind};
use tally_store_postgres::PostgresStore;
use tower::ServiceExt;
use uuid::Uuid;

async fn get(app: &axum::Router, uri: &str) -> (axum::http::StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 4 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn identity(email: &str) -> IdentityObservation {
    IdentityObservation {
        subject_key: format!("subject-{email}"),
        email: Some(email.into()),
        source_subject: None,
        source_subject_kind: None,
        authority: None,
        directory_key: None,
        application_key: None,
        display_label: None,
    }
}

fn observations(installation: Uuid) -> Vec<Observation> {
    let jamf = Uuid::now_v7();
    let mut out = Vec::new();
    for host in ["MBP-017", "MBP-018", "MBP-019"] {
        let mut o = crate::tests::usage_observation(ObservationKind::SoftwareInventory);
        o.installation_id = installation;
        o.connector.instance_id = jamf;
        o.connector.connector_type = "jamf_platform".into();
        o.service = tally_core::ServiceObservation::default();
        o.destination = tally_core::DestinationObservation::default();
        o.actor = tally_core::ActorObservation {
            hostname: Some(host.into()),
            device_key: Some(format!("{host}-jamf")),
            ..Default::default()
        };
        o.software = Some(tally_core::SoftwareObservation {
            key: "claude-key".into(),
            source_id: "claude-source".into(),
            name: "Claude".into(),
            version: Some("1.0".into()),
            publisher: None,
            bundle_id: None,
            signature_id: "claude".into(),
            signature_version: "test".into(),
            match_basis: "name".into(),
            reported_at: None,
        });
        out.push(o);
    }
    for connector_type in ["zscaler", "palo_alto"] {
        let mut o = crate::tests::usage_observation(ObservationKind::HttpMetadata);
        o.installation_id = installation;
        o.connector.connector_type = connector_type.into();
        o.actor.hostname = Some("lap-042".into());
        o.destination.host = Some(Hostname::parse("api.openai.com").unwrap());
        if connector_type == "zscaler" {
            o.actor.identity = Some(identity("alice@example.test"));
        }
        out.push(o);
    }
    out
}

#[tokio::test]
#[ignore = "requires disposable TALLY_AI_INVENTORY_TEST_POSTGRES_URL ending in tally_ai_inventory_test"]
#[allow(clippy::too_many_lines)]
async fn inventory_pages_search_and_details_are_backend_grouped_and_honest() {
    let url = std::env::var("TALLY_AI_INVENTORY_TEST_POSTGRES_URL").unwrap();
    assert!(url.ends_with("/tally_ai_inventory_test"));
    let store = Arc::new(PostgresStore::connect(&url).await.unwrap());
    store.migrate().await.unwrap();
    let installation = store
        .get_or_create_installation_identity()
        .await
        .unwrap()
        .installation_id;
    let state = crate::state_from_store(store, SecretCipher::from_hex(&"11".repeat(32)).unwrap())
        .await
        .unwrap();
    state
        .observations
        .append_observations(&observations(installation), &"ab".repeat(32))
        .await
        .unwrap();
    let app = crate::routes(state);

    // Four rows: three devices with Claude installed, one device with two network sources.
    let (status, first) = get(&app, "/api/v1/tally/ai-inventory?limit=2&fresh=true").await;
    assert_eq!(status, 200, "{first}");
    assert_eq!(first["total"], 4);
    assert_eq!(first["items"].as_array().unwrap().len(), 2);
    let cursor = first["next_cursor"].as_str().expect("more than one page");
    let (_, second) = get(
        &app,
        &format!("/api/v1/tally/ai-inventory?limit=2&cursor={cursor}"),
    )
    .await;
    assert_eq!(second["total"], 4, "totals do not depend on the page");
    assert!(second["next_cursor"].is_null());
    let mut keys: Vec<String> = [&first, &second]
        .iter()
        .flat_map(|page| page["items"].as_array().unwrap().iter())
        .map(|item| item["key"].as_str().unwrap().to_owned())
        .collect();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), 4, "pages neither overlap nor drop rows");

    let (_, search) = get(&app, "/api/v1/tally/ai-inventory?q=mbp-018").await;
    assert_eq!(search["total"], 1);
    let installed = &search["items"][0];
    assert_eq!(
        installed["state"]["summary"],
        "Installed; execution unknown"
    );
    assert_eq!(installed["identity"]["summary"]["label"], "Not reported");
    assert_eq!(installed["identity"]["request_actor_inferred"], false);

    let (_, network) = get(&app, "/api/v1/tally/ai-inventory?surface=network").await;
    assert_eq!(network["total"], 1);
    let row = &network["items"][0];
    assert_eq!(
        row["sources"].as_array().unwrap().len(),
        2,
        "both sources, one row"
    );
    assert_eq!(row["location"]["display"], "lap-042");
    assert_eq!(row["identity"]["summary"]["label"], "alice@example.test");
    assert_eq!(
        row["identity"]["summary"]["detail"],
        "User reported with this evidence · zscaler"
    );
    assert!(
        row["evidence_sentence"]
            .as_str()
            .unwrap()
            .contains("not proof it is running now")
            || row["evidence_sentence"]
                .as_str()
                .unwrap()
                .contains("not necessarily an AI request")
    );
    let facets = &network["facets"]["surface"];
    let count = |value: &str| {
        facets
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["value"] == value)
            .unwrap()["count"]
            .clone()
    };
    assert_eq!(count("device_app"), 3, "facets ignore their own selection");
    assert_eq!(count("network"), 1);

    let (_, evidence) = get(&app, "/api/v1/tally/ai-inventory?evidence=installed").await;
    assert_eq!(evidence["total"], 3);
    // A short window excludes nothing inventory-backed.
    let (_, window) = get(&app, "/api/v1/tally/ai-inventory?window_days=1").await;
    assert_eq!(window["total"], 4);

    let key = row["key"].as_str().unwrap();
    let (status, detail) = get(&app, &format!("/api/v1/tally/ai-inventory/{key}")).await;
    assert_eq!(status, 200, "{detail}");
    assert_eq!(detail["evidence"].as_array().unwrap().len(), 2);
    assert_eq!(detail["creator"]["label"], "Not reported");
    assert!(
        detail["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["detail"]["kind"] == "provider")
    );
    let (status, _) = get(&app, "/api/v1/tally/ai-inventory/does-not-exist").await;
    assert_eq!(status, 404);

    let (_, graph) = get(&app, "/api/v1/tally/ai-inventory/graph").await;
    assert_eq!(graph["total"], 4);
    let sum: u64 = graph["root"]["children"]
        .as_array()
        .unwrap()
        .iter()
        .map(|surface| surface["count"].as_u64().unwrap())
        .sum();
    assert_eq!(sum, 4);
    assert!(
        graph["root"]["children"]
            .as_array()
            .unwrap()
            .iter()
            .all(|category| category["kind"] == "category"
                && category["children"][0]["kind"] == "location"),
        "the map is estate, surface, location, item: {graph:#}"
    );

    for bad in [
        "/api/v1/tally/ai-inventory?surface=nope",
        "/api/v1/tally/ai-inventory?evidence=nope",
        "/api/v1/tally/ai-inventory?cursor=garbage",
        "/api/v1/tally/ai-inventory?review=maybe",
    ] {
        assert_eq!(get(&app, bad).await.0, 400, "{bad}");
    }
}

async fn post(app: &axum::Router, uri: &str, body: &str) -> axum::http::StatusCode {
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

/// BUG-053: adding or removing the evaluation workspace changes the estate, so the next plain
/// inventory read (no `fresh`) must show it instead of the previously grouped rows.
#[tokio::test]
#[ignore = "requires disposable TALLY_AI_INVENTORY_TEST_POSTGRES_URL ending in tally_ai_inventory_test"]
async fn inventory_shows_evaluation_data_without_a_forced_refresh() {
    let url = std::env::var("TALLY_AI_INVENTORY_TEST_POSTGRES_URL").unwrap();
    assert!(url.ends_with("/tally_ai_inventory_test"));
    let store = Arc::new(PostgresStore::connect(&url).await.unwrap());
    store.migrate().await.unwrap();
    let installation = store
        .get_or_create_installation_identity()
        .await
        .unwrap()
        .installation_id;
    let state = crate::state_from_store(store, SecretCipher::from_hex(&"22".repeat(32)).unwrap())
        .await
        .unwrap();
    state
        .observations
        .append_observations(&observations(installation), &"cd".repeat(32))
        .await
        .unwrap();
    let app = crate::routes(state);

    let (_, before) = get(&app, "/api/v1/tally/ai-inventory?limit=5").await;
    let before = before["total"].as_u64().unwrap();
    assert_eq!(before, 4);
    assert_eq!(post(&app, "/api/v1/tally/data/sample", "{}").await, 200);
    let (_, added) = get(&app, "/api/v1/tally/ai-inventory?limit=5").await;
    assert!(
        added["total"].as_u64().unwrap() > before,
        "evaluation data must appear on the next read: {}",
        added["total"]
    );
    assert_eq!(
        post(
            &app,
            "/api/v1/tally/data/sample/delete",
            r#"{"confirmation":"delete evaluation data"}"#
        )
        .await,
        200
    );
    let (_, removed) = get(&app, "/api/v1/tally/ai-inventory?limit=5").await;
    assert_eq!(
        removed["total"], before,
        "removal must show on the next read"
    );
}
