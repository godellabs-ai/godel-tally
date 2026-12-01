use super::*;
use axum::{Json, extract::Query, response::IntoResponse, routing::get};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

#[test]
fn every_collector_adapter_is_accepted_by_the_import_api() {
    for adapter in VendorAdapter::value_variants() {
        assert!(
            serde_json::from_value::<tally_api::ImportAdapterInput>(json!(adapter.key())).is_ok(),
            "missing import adapter {}",
            adapter.key()
        );
    }
}

#[tokio::test]
#[ignore = "requires disposable TALLY_SCHEDULE_PAGING_TEST_POSTGRES_URL"]
async fn embedded_worker_resumes_a_throttled_inventory_and_commits_every_page() -> Result<()> {
    let state = test_state().await?;
    let store = &state.postgres;
    let identity = store.get_or_create_installation_identity().await?;
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (origin, server) = servicenow_fixture(requests.clone()).await?;
    let source = schedule(&state, "servicenow", &origin).await?;
    let owner = Uuid::new_v4();
    let start = std::time::Instant::now();
    let mut attempts = 0;
    loop {
        let previous = requests.lock().unwrap().len();
        run_due_connector_jobs(&state, owner, 60).await?;
        attempts += 1;
        let fetched = requests.lock().unwrap().len() - previous;
        assert!((1..=8).contains(&fetched));
        let job = store
            .list_connector_jobs()
            .await?
            .into_iter()
            .find(|j| j.connector_instance_id == source)
            .unwrap();
        let cursor = store.connector_cursor(source).await?.unwrap();
        if job.last_error_code.is_some() {
            assert_eq!(job.last_error_code.as_deref(), Some("source_rate_limited"));
            assert_eq!(cursor, "agents-v1:200");
            assert!(
                job.next_run_at
                    >= job
                        .last_finished_at
                        .map(|t| t + chrono::Duration::seconds(60))
            );
        } else if cursor == "agents-v1:" {
            assert!(
                job.next_run_at
                    >= job
                        .last_finished_at
                        .map(|t| t + chrono::Duration::seconds(3600))
            );
            break;
        } else {
            assert!(
                job.next_run_at
                    <= job
                        .last_finished_at
                        .map(|t| t + chrono::Duration::seconds(15))
            );
        }
        assert!(attempts < 12);
        store
            .request_connector_sync(identity.installation_id, source, Utc::now())
            .await?;
    }
    assert_eq!(
        *requests.lock().unwrap(),
        [0, 100, 200, 200, 300, 400, 500, 600, 700, 800, 900, 1000]
    );
    let rows: i64 = sqlx::query_scalar(
        "SELECT SUM(records_read)::bigint FROM connector_runs
         WHERE connector_instance_id = $1 AND status = 'completed'",
    )
    .bind(source)
    .fetch_one(store.pool())
    .await?;
    assert_eq!(rows, 1013);
    assert!(attempts < 11);
    eprintln!(
        "{rows} records, {attempts} leases, elapsed {:?}",
        start.elapsed()
    );
    server.abort();
    copilot_continuation(&state).await
}

/// Exercise the public import endpoints directly, bypassing the worker's source-side filters.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL and ClickHouse admission fixtures"]
async fn mixed_and_ordinary_only_imports_keep_only_ai_in_both_stores() -> Result<()> {
    let ch = env::var("TALLY_ADMISSION_TEST_CLICKHOUSE_URL")?;
    let state = tally_api::with_clickhouse(test_state().await?, &ch, "ggate", 90, true).await?;
    let source = Uuid::new_v4();
    let row = |host: &str, device: &str| {
        json!({
            "timestamp": Utc::now(), "producer": "resolver-a", "event_id": device,
            "query": host, "client_ip": "192.0.2.1", "network_scope": "test", "device_id": device
        })
    };
    let ordinary = row("ordinary.example.test", "ordinary-device");
    let ai = row("api.openai.com", "ai-device");
    for (checkpoint, rows, expected) in [
        ("mixed", vec![ai, ordinary.clone()], 1),
        ("only-ordinary", vec![ordinary], 0),
    ] {
        let mut request = json!({
            "adapter":"generic_dns", "connector_instance_id": source,
            "checkpoint":checkpoint, "data":serde_json::to_string(&rows)?
        });
        let preview = import_request(&state, "/api/v1/tally/imports/preview", &request).await?;
        assert_eq!(preview["accepted"], expected);
        assert_eq!(preview["ignored"], 1);
        assert_eq!(preview["observation_count"], expected);
        assert!(!preview["samples"].to_string().contains("ordinary"));
        request["confirm_canonical_digest"] = preview["canonical_digest"].clone();
        let commit = import_request(&state, "/api/v1/tally/imports", &request).await?;
        assert_eq!(commit["accepted"], expected);
        let replay = import_request(&state, "/api/v1/tally/imports", &request).await?;
        assert_eq!(replay["status"], "duplicate");
        assert_eq!(
            state.postgres.connector_cursor(source).await?.as_deref(),
            Some(checkpoint)
        );
    }
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT observation_id FROM identity_facts WHERE connector_instance_id = $1",
    )
    .bind(source)
    .fetch_all(state.postgres.pool())
    .await?;
    assert_eq!(ids.len(), 1);
    let query = format!(
        "SELECT observation_id, JSONExtractString(payload,'destination','host') FROM ggate.tally_ai_events FINAL WHERE connector_id = '{source}'"
    );
    let raw = reqwest::Client::new()
        .get(&ch)
        .query(&[("query", query)])
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    assert_eq!(raw.trim(), format!("{}\tapi.openai.com", ids[0]));
    Ok(())
}

async fn import_request(state: &tally_api::AppState, path: &str, request: &Value) -> Result<Value> {
    let response = tally_api::routes(state.clone())
        .oneshot(
            axum::http::Request::post(path)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(request.to_string()))?,
        )
        .await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 65536).await?;
    let value = serde_json::from_slice(&bytes)?;
    ensure!(status.is_success(), "{path} returned {status}: {value}");
    Ok(value)
}

async fn servicenow_fixture(
    calls: Arc<Mutex<Vec<usize>>>,
) -> Result<(String, tokio::task::JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let fixture = Router::new().route(
        "/api/now/table/sn_aia_agent",
        get(
            move |Query(query): Query<std::collections::HashMap<String, String>>| {
                let calls = calls.clone();
                async move {
                    let offset = query["sysparm_offset"].parse::<usize>().unwrap();
                    let mut calls = calls.lock().unwrap();
                    let throttle = offset == 200 && !calls.contains(&offset);
                    calls.push(offset);
                    if throttle {
                        return StatusCode::TOO_MANY_REQUESTS.into_response();
                    }
                    let rows = (offset..(offset + 100).min(1013))
                        .map(|i| {
                            json!({
                                "sys_id": format!("{i:032x}"),
                                "name": format!("Fixture {i}"),
                                "active": "true"
                            })
                        })
                        .collect::<Vec<_>>();
                    Json(json!({"result":rows})).into_response()
                }
            },
        ),
    );
    let server = tokio::spawn(async move { axum::serve(listener, fixture).await.unwrap() });
    Ok((origin, server))
}

async fn test_state() -> Result<tally_api::AppState> {
    let url = env::var("TALLY_SCHEDULE_PAGING_TEST_POSTGRES_URL")?;
    ensure!(url.ends_with("/tally_schedule_paging_test"));
    let store = Arc::new(PostgresStore::connect(&url).await?);
    store.migrate().await?;
    let state =
        tally_api::state_from_store(store.clone(), SecretCipher::from_host_secret(b"fixture"))
            .await?;
    Ok(state)
}

async fn schedule(state: &tally_api::AppState, platform: &str, origin: &str) -> Result<Uuid> {
    let schedule = json!({
        "source_kind": "managed_agents",
        "platform": platform,
        "base_url": origin,
        "api_key": "fixture-key",
        "friendly_name": "Paging fixture",
        "interval_seconds": 3600,
        "acknowledge_source_access": true
    });
    let response = tally_api::routes(state.clone())
        .oneshot(
            axum::http::Request::post("/api/v1/tally/connectors/schedules")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(schedule.to_string()))?,
        )
        .await?;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 65536).await?;
    ensure!(
        status.is_success(),
        "schedule response {status}: {}",
        String::from_utf8_lossy(&body)
    );
    let response: Value = serde_json::from_slice(&body)?;
    let source: Uuid = serde_json::from_value(response["connector_instance_id"].clone())?;
    Ok(source)
}

async fn copilot_continuation(state: &tally_api::AppState) -> Result<()> {
    use axum::extract::OriginalUri;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let base = origin.clone();
    let fixture = Router::new().route(
        "/api/data/v9.2/bots",
        get(move |OriginalUri(uri): OriginalUri| {
            let base = base.clone();
            async move {
                let token = "a".repeat(3000);
                let url = url::Url::parse(&format!("{base}{uri}")).unwrap();
                let next = url.query_pairs().find(|(key, _)| key == "$skiptoken");
                let id = if let Some((_, value)) = next {
                    assert_eq!(value, token);
                    "second"
                } else {
                    "first"
                };
                let mut page =
                    json!({"value":[{"botid":id,"name":id,"statecode":0,"statuscode":1}]});
                if id == "first" {
                    page["@odata.nextLink"] = json!(format!("{url}&$skiptoken={token}"));
                }
                Json(page)
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, fixture).await.unwrap() });
    let source = schedule(state, "copilot_studio", &origin).await?;
    run_due_connector_jobs(state, Uuid::new_v4(), 60).await?;
    let runs: Vec<(String, i64)> = sqlx::query_as(
        "SELECT cursor_after, records_read FROM connector_runs
        WHERE connector_instance_id = $1 AND status = 'completed' ORDER BY started_at",
    )
    .bind(source)
    .fetch_all(state.postgres.pool())
    .await?;
    assert_eq!(runs.len(), 2);
    assert!(runs[0].0.starts_with("agents-encoded:") && runs[0].0.len() > 2048);
    assert_eq!(runs[0].1, 1);
    assert_eq!(runs[1], ("agents-v1:".to_owned(), 1));
    server.abort();
    Ok(())
}
