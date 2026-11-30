//! Host registry ownership is part of the embedding API, not a deployment convention.
use super::*;
use axum::{body::Body, http::Request};
use tower::ServiceExt;

fn state() -> AppState {
    let (registry, manifest) = embedded_registry().unwrap();
    AppState {
        postgres: Arc::new(PostgresStore::from_pool(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://localhost/tally_router_test")
                .unwrap(),
        )),
        observations: Arc::new(ObservationBuffer::new()),
        pending_flows: Arc::new(ObservationBuffer::new()),
        registry: Arc::new(RegistryRuntime::new(registry, vec![]).unwrap()),
        registry_manifest: Arc::new(manifest),
        purge_lock: Arc::new(Mutex::new(())),
        classification_lock: Arc::new(Mutex::new(())),
        secret_cipher: Arc::new(SecretCipher::from_bytes([7; 32])),
        started_at: Utc::now(),
    }
}

#[tokio::test]
async fn embedded_routes_compose_with_host_mcp_registry_without_a_second_decision_api() {
    // Gate already mounts GET+POST here. Duplicate methods panic during router assembly.
    let host = Router::new().route(
        "/api/v1/tally/registry/mcp",
        get(|| async { StatusCode::NO_CONTENT }).post(|| async { StatusCode::CREATED }),
    );
    let app = host.merge(routes(state()));
    for (method, path, expected) in [
        ("GET", "/api/v1/tally/registry/mcp", StatusCode::NO_CONTENT),
        ("POST", "/api/v1/tally/registry/mcp", StatusCode::CREATED),
        (
            "POST",
            "/api/v1/tally/registry/mcp/sanctions",
            StatusCode::NOT_FOUND,
        ),
        (
            "GET",
            "/api/v1/tally/local-host/self-scan",
            StatusCode::NOT_FOUND,
        ),
        (
            "POST",
            "/api/v1/tally/local-host/self-scan",
            StatusCode::NOT_FOUND,
        ),
        ("GET", "/api/v1/tally/health/live", StatusCode::OK),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{method} {path}");
    }
}

#[tokio::test]
async fn standalone_router_keeps_tally_mcp_decision_handler() {
    let response = router(state())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/tally/registry/mcp/sanctions")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"server_keys":[],"sanctioned":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    // Handler validation happens before database access; this proves the standalone mount remains.
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}
