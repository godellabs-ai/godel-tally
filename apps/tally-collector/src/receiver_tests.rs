use super::*;
use axum::body::Body;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

const AUTHORIZATION: &str = "Bearer receiver-test-only";

fn state() -> ReceiverState {
    ReceiverState {
        client: collector_http_client().unwrap(),
        api_base: Url::parse("http://127.0.0.1:9/api/v1/tally/").unwrap(),
        adapter: VendorAdapter::Zscaler,
        installation_id: Uuid::nil(),
        connector_instance_id: Uuid::from_u128(702),
        source_lineage_id: "synthetic_receiver_test".into(),
        pseudonymization_key: PseudonymizationKey::new(&[7; 32]).unwrap(),
        authorization_sha256: Sha256::digest(AUTHORIZATION.as_bytes()).into(),
        admission: Arc::new(Semaphore::new(1)),
        request_timeout: Duration::from_millis(100),
    }
}

async fn serve(state: ReceiverState) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, receiver_router(state)).await.unwrap();
    });
    (address, task)
}

async fn incomplete_body_response(address: SocketAddr, authorization: &str) -> String {
    let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
    // Declare a body without sending it. Reading Bytes before the admission middleware
    // would hang, rather than reject the unauthorized or saturated request immediately.
    socket.write_all(format!("POST /ingest HTTP/1.1\r\nHost: localhost\r\nAuthorization: {authorization}\r\nContent-Length: 100000\r\n\r\n").as_bytes()).await.unwrap();
    let mut bytes = [0; 2048];
    let count = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8(bytes[..count].to_vec()).unwrap()
}

#[tokio::test]
async fn receiver_rejects_unauthorized_and_busy_requests_before_body_reads() {
    let mut state = state();
    state.request_timeout = Duration::from_secs(90);
    let limiter = state.admission.clone();
    let permit = limiter.clone().acquire_owned().await.unwrap();
    let (address, task) = serve(state).await;
    let unauthorized = incomplete_body_response(address, "Bearer wrong").await;
    assert!(unauthorized.starts_with("HTTP/1.1 401"));
    let busy = incomplete_body_response(address, AUTHORIZATION).await;
    assert!(busy.starts_with("HTTP/1.1 503"));
    assert!(busy.to_ascii_lowercase().contains("retry-after: 1"));
    assert!(busy.contains("receiver_busy"));
    let client = reqwest::Client::new();
    assert!(
        client
            .get(format!("http://{address}/healthz"))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    drop(permit);
    assert_eq!(
        client
            .post(format!("http://{address}/ingest"))
            .header(header::AUTHORIZATION, AUTHORIZATION)
            .body("[]")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(limiter.available_permits(), 1);
    task.abort();
}

#[tokio::test]
async fn receiver_deadline_releases_capacity_and_returns_retryable_failure() {
    let state = state();
    let limiter = state.admission.clone();
    let (address, task) = serve(state).await;
    let timeout = incomplete_body_response(address, AUTHORIZATION).await;
    assert!(timeout.starts_with("HTTP/1.1 503"));
    assert!(timeout.contains("receiver_deadline_exceeded"));
    assert!(timeout.to_ascii_lowercase().contains("retry-after: 1"));
    assert_eq!(limiter.available_permits(), 1);
    let response = reqwest::Client::new()
        .post(format!("http://{address}/ingest"))
        .header(header::AUTHORIZATION, AUTHORIZATION)
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    task.abort();
}

#[tokio::test]
async fn receiver_distinguishes_invalid_payloads_from_retryable_backend_failures() {
    let state = state();
    let limiter = state.admission.clone();
    let app = receiver_router(state);
    for (body, encoding, expected) in [
        ("{broken", "identity", StatusCode::BAD_REQUEST),
        ("{}", "br", StatusCode::UNSUPPORTED_MEDIA_TYPE),
        (
            r#"{"time":1786615200,"host":"api.openai.com","record_id":"retry-me"}"#,
            "identity",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        for _ in 0..2 {
            let response = app
                .clone()
                .oneshot(
                    Request::post("/ingest")
                        .header(header::AUTHORIZATION, AUTHORIZATION)
                        .header(header::CONTENT_ENCODING, encoding)
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
            assert_eq!(
                response.headers().contains_key(header::RETRY_AFTER),
                expected == StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(limiter.available_permits(), 1);
        }
    }
}

#[test]
fn receiver_cli_bounds_concurrency_and_deadline() {
    for (flag, value) in [
        ("--max-in-flight", "0"),
        ("--max-in-flight", "33"),
        ("--request-timeout-seconds", "4"),
        ("--request-timeout-seconds", "301"),
    ] {
        assert!(
            Cli::try_parse_from([
                "tally-collector",
                "receive",
                "--adapter",
                "palo-alto",
                "--authorization-env",
                "TALLY_TEST_AUTH",
                flag,
                value
            ])
            .is_err()
        );
    }
    let cli = Cli::try_parse_from([
        "tally-collector",
        "receive",
        "--adapter",
        "zscaler",
        "--authorization-env",
        "TALLY_TEST_AUTH",
    ])
    .unwrap();
    let Command::Receive(args) = cli.command else {
        panic!("receiver arguments")
    };
    assert_eq!(args.max_in_flight, 2);
    assert_eq!(args.request_timeout_seconds, 90);
}

#[tokio::test]
async fn receiver_rejects_oversized_transport_and_expanded_gzip() {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;
    let state = state();
    let limiter = state.admission.clone();
    let app = receiver_router(state);
    let body = vec![b' '; MAX_IMPORT_BYTES + 1];
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&body).unwrap();
    for (payload, encoding) in [(body, "identity"), (encoder.finish().unwrap(), "gzip")] {
        let response = app
            .clone()
            .oneshot(
                Request::post("/ingest")
                    .header(header::AUTHORIZATION, AUTHORIZATION)
                    .header(header::CONTENT_ENCODING, encoding)
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(limiter.available_permits(), 1);
    }
}

#[tokio::test]
#[ignore = "requires disposable native HTTPS API, PostgreSQL, TALLY_SECRET_KEY and test login"]
#[allow(clippy::too_many_lines)]
async fn receiver_native_intake_restart_replay_and_privacy() {
    use flate2::{Compression, write::GzEncoder};
    use serde_json::{Value, json};
    use std::io::Write;

    let base = Url::parse(&env::var("TALLY_RECEIVER_E2E_API_URL").unwrap()).unwrap();
    assert_eq!(base.scheme(), "https");
    assert_eq!(base.host_str(), Some("127.0.0.1"));
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();
    // Native Tally validates against its configured public origin even on loopback.
    let origin = env::var("TALLY_URL").unwrap_or_else(|_| base.origin().ascii_serialization());
    let login = client.post(base.join("/api/v1/auth/login").unwrap())
        .header(header::ORIGIN, origin)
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
    for (adapter, source_env, label) in [
        (
            VendorAdapter::Zscaler,
            "TALLY_ZSCALER_E2E_SOURCE",
            "Zscaler forwarding · synthetic preview",
        ),
        (
            VendorAdapter::PaloAlto,
            "TALLY_PALO_E2E_SOURCE",
            "Palo Alto forwarding · synthetic preview",
        ),
    ] {
        let source = Uuid::parse_str(&env::var(source_env).unwrap()).unwrap();
        postgres
            .register_connector_named(
                identity.installation_id,
                source,
                &adapter.descriptor(),
                Some(label),
            )
            .await
            .unwrap();
        let mut state = state();
        state.client = client.clone();
        state.api_base = base.join("/api/v1/tally/").unwrap();
        state.adapter = adapter;
        state.installation_id = identity.installation_id;
        state.connector_instance_id = source;
        state.pseudonymization_key =
            PseudonymizationKey::new(identity.pseudonymization_key()).unwrap();
        state.request_timeout = Duration::from_secs(90);
        let input = if adapter == VendorAdapter::Zscaler {
            serde_json::to_vec(&json!([
                {"time":at.to_rfc3339(),"record_id":format!("synthetic-proxy-contact-{}",at.timestamp_millis()),"host":"api.openai.com","login":"proxy-preview@example.test","device_hostname":"synthetic-proxy-laptop","user_agent":"PRIVATE_RECEIVER_CANARY"},
                {"time":at.to_rfc3339(),"record_id":format!("synthetic-proxy-request-{}",at.timestamp_millis()),"url":"https://api.anthropic.com/v1/messages?secret=PRIVATE_RECEIVER_CANARY","login":"proxy-preview@example.test","device_hostname":"synthetic-proxy-laptop","cookies":"PRIVATE_RECEIVER_CANARY"}
            ])).unwrap()
        } else {
            let sequence = 7_003_061_085_139_304_175_i64 + at.timestamp_millis() * 2;
            let first = json!({"event":{"DeviceSN":"fixture-firewall","TimeGenerated":at.to_rfc3339(),"SequenceNumber":sequence,"LogType":"URL","URL":"api.anthropic.com/v1/messages?secret=PRIVATE_RECEIVER_CANARY","SourceAddress":"10.92.0.10","SourceUser":"firewall-preview@example.test","SourceDeviceHost":"synthetic-firewall-laptop","HTTPHeaders":"PRIVATE_RECEIVER_CANARY"},"host":"PRIVATE_RECEIVER_CANARY"});
            let second = json!({"event":{"DeviceSN":"fixture-firewall","TimeGenerated":at.to_rfc3339(),"SequenceNumber":sequence+1,"LogType":"URL","URLDomain":"api.openai.com","DestinationAddress":"203.0.113.10","DestinationPort":443,"SourceAddress":"10.92.0.10","SourceDeviceHost":"synthetic-firewall-laptop","Protocol":"tcp"}});
            let mut other_producer = first.clone();
            other_producer["event"]["DeviceSN"] = json!("fixture-firewall-b");
            let mut other_type = first.clone();
            other_type["event"]["LogType"] = json!("TRAFFIC");
            format!(
                "{}{}{}{}",
                serde_json::to_string_pretty(&first).unwrap(),
                serde_json::to_string_pretty(&second).unwrap(),
                serde_json::to_string_pretty(&other_producer).unwrap(),
                serde_json::to_string_pretty(&other_type).unwrap()
            )
            .into_bytes()
        };
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&input).unwrap();
        let compressed = encoder.finish().unwrap();
        let event_url = base
            .join(&format!(
                "/api/v1/tally/event-stream?connector_id={source}&page_size=100"
            ))
            .unwrap();
        let mut original = None;
        for _ in 0..2 {
            // Destroy and recreate the actual HTTP listener/state between deliveries.
            // There is no receiver-local checkpoint to mask a missing durable replay guard.
            let (address, task) = serve(state.clone()).await;
            let response = client
                .post(format!("http://{address}/ingest"))
                .header(header::AUTHORIZATION, AUTHORIZATION)
                .header(header::CONTENT_ENCODING, "gzip")
                .body(compressed.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::NO_CONTENT,
                "{}",
                response.text().await.unwrap()
            );
            let events: Value = client
                .get(event_url.clone())
                .header(header::COOKIE, &cookie)
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            assert!(!events.to_string().contains("PRIVATE_RECEIVER_CANARY"));
            let mut ids = events["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|event| event["observation_id"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>();
            ids.sort();
            assert!(ids.len() >= 2);
            let finding_ids = events["findings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|finding| finding["finding_id"].as_str().unwrap())
                .collect::<std::collections::BTreeSet<_>>();
            let findings: Value = client
                .get(base.join("/api/v1/tally/findings").unwrap())
                .header(header::COOKIE, &cookie)
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            let counts: BTreeMap<_, _> = findings
                .as_object()
                .unwrap()
                .values()
                .flat_map(|group| group.as_array().unwrap())
                .filter_map(|finding| {
                    let id = finding["finding_id"].as_str().unwrap();
                    finding_ids
                        .contains(id)
                        .then(|| (id.to_owned(), finding["usage_count"].as_u64().unwrap()))
                })
                .collect();
            assert_eq!(counts.len(), finding_ids.len());
            if let Some((total, previous, previous_counts)) = &original {
                assert_eq!(&events["total"], total);
                assert_eq!(&ids, previous);
                assert_eq!(&counts, previous_counts, "replay must not increment usage");
            } else {
                original = Some((events["total"].clone(), ids, counts));
            }
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
    }
}

#[tokio::test]
#[ignore = "requires authorized native HTTPS preview, PostgreSQL/ClickHouse, import credentials and test login"]
#[allow(clippy::too_many_lines)]
async fn passive_network_native_receiver_restart_replay_and_evidence() {
    use serde_json::{Value, json};
    let base = Url::parse(&env::var("TALLY_RECEIVER_E2E_API_URL").unwrap()).unwrap();
    assert_eq!(base.scheme(), "https");
    assert_eq!(base.host_str(), Some("127.0.0.1"));
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();
    let login=client.post(base.join("/api/v1/auth/login").unwrap()).header(header::ORIGIN,env::var("TALLY_URL").unwrap()).json(&json!({"email":env::var("TALLY_RECEIVER_E2E_EMAIL").unwrap(),"password":env::var("TALLY_RECEIVER_E2E_PASSWORD").unwrap()})).send().await.unwrap().error_for_status().unwrap();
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
    let at = DateTime::from_timestamp_millis(Utc::now().timestamp_millis() - 30_000).unwrap();
    for (adapter, source, label, input, kind) in [
        (
            VendorAdapter::Route53Resolver,
            "ddddddd1-7777-4777-8777-777777777771",
            "Route 53 · synthetic passive preview",
            json!([
                {"version":"1.1","account_id":"123456789012","region":"us-east-1","vpc_id":"vpc-0123456789abcdef0","query_timestamp":at,"query_name":"api.openai.com.","query_type":"A","query_class":"IN","rcode":"NOERROR","srcaddr":"10.94.0.1","srcport":45000,"transport":"UDP","answers":[{"rdata":"PASSIVE_PRIVATE_CANARY"}]},
                {"version":"1.1","account_id":"123456789012","region":"us-east-1","resource_id":"rp-preview-profile","query_timestamp":at,"query_name":"api.anthropic.com.","query_type":"AAAA","query_class":"IN","rcode":"NOERROR","srcaddr":"10.94.0.1","srcport":45001,"transport":"TCP"}
            ]),
            "dns_query",
        ),
        (
            VendorAdapter::GenericDns,
            "ddddddd2-7777-4777-8777-777777777772",
            "Corporate DNS · synthetic passive preview",
            json!([
                {"timestamp":at,"producer":"resolver-a","event_id":format!("dns-{}",at.timestamp_millis()),"query":"api.openai.com","client_ip":"10.94.0.1","network_scope":"office-a","device_id":"synthetic-device-a","hostname":"synthetic-dns-laptop"},
                {"timestamp":at,"producer":"resolver-b","event_id":format!("dns-{}",at.timestamp_millis()),"query":"api.openai.com","client_ip":"10.94.0.1","network_scope":"office-b","device_id":"synthetic-device-a","hostname":"synthetic-dns-other"}
            ]),
            "dns_query",
        ),
        (
            VendorAdapter::GenericProxy,
            "ddddddd3-7777-4777-8777-777777777773",
            "Corporate proxy · synthetic passive preview",
            json!([
                {"timestamp":at,"producer":"proxy-a","event_id":format!("proxy-{}",at.timestamp_millis()),"host":"api.anthropic.com","client_ip":"10.94.0.1","destination_port":443,"status_code":403,"action":"blocked","authenticated_user_email":"passive-preview@example.test","device_id":"synthetic-proxy-device","hostname":"synthetic-proxy-host"},
                {"timestamp":at,"producer":"proxy-b","event_id":format!("proxy-{}",at.timestamp_millis()),"host":"api.openai.com","client_ip":"10.94.0.1","destination_port":443}
            ]),
            "http_metadata",
        ),
    ] {
        let source = Uuid::parse_str(source).unwrap();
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
        let mut receiver = state();
        receiver.client = client.clone();
        receiver.api_base = base.join("/api/v1/tally/").unwrap();
        receiver.adapter = adapter;
        receiver.installation_id = identity.installation_id;
        receiver.connector_instance_id = source;
        receiver.pseudonymization_key =
            PseudonymizationKey::new(identity.pseudonymization_key()).unwrap();
        receiver.request_timeout = Duration::from_secs(90);
        let mut ids = Vec::new();
        for attempt in 0..2 {
            let (address, task) = serve(receiver.clone()).await;
            let response = client
                .post(format!("http://{address}/ingest"))
                .header(header::AUTHORIZATION, AUTHORIZATION)
                .body(input.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
            task.abort();
            let events:Value=client.get(base.join(&format!("/api/v1/tally/event-stream?connector_id={source}&page_size=100&include_identity=true")).unwrap()).header(header::COOKIE,&cookie).send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
            let current: Vec<_> = events["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["observed_at"] == json!(at))
                .collect();
            assert_eq!(
                current.len(),
                2,
                "two distinct producers or scopes survive intake"
            );
            let current_ids: Vec<_> = current
                .iter()
                .map(|e| e["observation_id"].clone())
                .collect();
            if attempt == 0 {
                ids = current_ids;
            } else {
                assert_eq!(ids, current_ids);
            }
            for event in &current {
                assert_eq!(event["kind"], kind);
                assert!(event["network"]["request_count"].is_null());
                assert_ne!(event["service"]["ai_request"], true);
                assert!(event["mcp"].is_null() && event["process"].is_null());
                assert!(
                    !serde_json::to_string(event)
                        .unwrap()
                        .contains("PASSIVE_PRIVATE_CANARY")
                );
            }
            if adapter == VendorAdapter::Route53Resolver {
                assert!(current.iter().all(|e| e["actor"]["identity"].is_null()));
                assert_eq!(
                    current
                        .iter()
                        .filter(|e| e["network"]["network_key"].is_null())
                        .count(),
                    1
                );
            }
            if adapter == VendorAdapter::GenericDns {
                assert_ne!(
                    current[0]["actor"]["device_key"],
                    current[1]["actor"]["device_key"]
                );
            }
            if adapter == VendorAdapter::GenericProxy {
                assert_eq!(
                    current
                        .iter()
                        .filter(
                            |e| e["actor"]["identity"]["email"] == "passive-preview@example.test"
                        )
                        .count(),
                    1
                );
            }
        }
        let findings: Value = client
            .get(base.join("/api/v1/tally/findings").unwrap())
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let owned: Vec<_> = findings
            .as_object()
            .unwrap()
            .values()
            .flat_map(|v| v.as_array().unwrap())
            .filter(|f| {
                f["connectors"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c["connector_instance_id"] == source.to_string())
            })
            .collect();
        assert_ne!(owned, [] as [&Value; 0]);
        assert!(
            owned
                .iter()
                .all(|f| f["evidence_kind"] == "network_activity"),
            "passive contact must not become AI usage"
        );
        let receipts: Value = client
            .get(
                base.join(&format!("/api/v1/tally/connectors/{source}/runs?limit=10"))
                    .unwrap(),
            )
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            receipts["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["deduplicated"].as_u64().unwrap_or(0) >= 2)
        );
        let (address, task) = serve(receiver).await;
        let invalid = client
            .post(format!("http://{address}/ingest"))
            .header(header::AUTHORIZATION, AUTHORIZATION)
            .body("{\"private_body\":\"PASSIVE_PRIVATE_CANARY\"}")
            .send()
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
        task.abort();
    }
}
