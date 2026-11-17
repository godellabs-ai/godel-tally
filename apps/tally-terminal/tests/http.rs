//! Exercise the actual CLI against HTTP: credentials, origin, errors, redirects and paging.
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::process::Command;

async fn execute(
    origin: &str,
    dir: &std::path::Path,
    args: &[&str],
    input: Option<&str>,
) -> std::process::Output {
    use tokio::io::AsyncWriteExt;
    let mut command = Command::new(env!("CARGO_BIN_EXE_tally"));
    command
        .args(["--url", origin, "--session-file"])
        .arg(dir.join("session.json"))
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if input.is_some() {
        command.stdin(Stdio::piped());
    }
    let mut child = command.spawn().unwrap();
    if let Some(input) = input {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    child.wait_with_output().await.unwrap()
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One real process/session lifecycle against two independent HTTP servers.
async fn cli_uses_session_origin_and_paging_without_leaking_or_forwarding_credentials() {
    async fn login(headers: HeaderMap, Json(body): Json<Value>) -> impl IntoResponse {
        assert_eq!(body["password"], "password-secret-canary");
        assert!(headers.contains_key("origin"));
        (
            [(
                "set-cookie",
                "tally_session=credential-secret-canary; HttpOnly; Secure; SameSite=Lax",
            )],
            Json(json!({"user":{"role":"admin"}})),
        )
    }
    async fn events(
        headers: HeaderMap,
        axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
    ) -> Json<Value> {
        assert_eq!(headers["cookie"], "tally_session=credential-secret-canary");
        assert_eq!(q["page"], "2");
        assert_eq!(q["snapshot"], "1234");
        assert_eq!(q["q"], "AI + MCP & apps");
        Json(json!({"items":[],"snapshot":1234,"page":2}))
    }
    let count = Arc::new(AtomicUsize::new(0));
    let receiver = Router::new()
        .fallback(|State(count): State<Arc<AtomicUsize>>| async move {
            count.fetch_add(1, Ordering::SeqCst);
            Json(json!({}))
        })
        .with_state(count.clone());
    let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = format!("http://{}", sink.local_addr().unwrap());
    let sink_task = tokio::spawn(async move { axum::serve(sink, receiver).await.unwrap() });
    let app = Router::new()
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/tally/event-stream", get(events))
        .route(
            "/api/v1/tally/overview",
            get(move || {
                let target = target.clone();
                async move { Redirect::temporary(&target) }
            }),
        )
        .route(
            "/api/v1/tally/registry/providers",
            get(|| async {
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error":"Administrator access required"})),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let directory = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let login = execute(
        &origin,
        directory.path(),
        &[
            "login",
            "--email",
            "operator@example.test",
            "--password-stdin",
        ],
        Some("password-secret-canary\n"),
    )
    .await;
    assert!(
        login.status.success(),
        "{}",
        String::from_utf8_lossy(&login.stderr)
    );
    assert!(!String::from_utf8_lossy(&login.stdout).contains("secret-canary"));
    assert!(!String::from_utf8_lossy(&login.stderr).contains("secret-canary"));
    let events = execute(
        &origin,
        directory.path(),
        &[
            "events",
            "--page",
            "2",
            "--snapshot",
            "1234",
            "--query",
            "AI + MCP & apps",
        ],
        None,
    )
    .await;
    assert!(
        events.status.success(),
        "{}",
        String::from_utf8_lossy(&events.stderr)
    );
    let payload: Value = serde_json::from_slice(&events.stdout).unwrap();
    assert_eq!(payload["page"], 2);
    let redirect = execute(&origin, directory.path(), &["overview"], None).await;
    assert!(!redirect.status.success());
    assert_eq!(count.load(Ordering::SeqCst), 0);
    let denied = execute(&origin, directory.path(), &["registry", "providers"], None).await;
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("HTTP 403"));
    assert!(!String::from_utf8_lossy(&denied.stderr).contains("credential-secret-canary"));
    server.abort();
    sink_task.abort();
}

/// BUG-058: usage errors exit 2 without a doubled prefix, `decide` accepts a registry key,
/// and a rejected request reads as a sentence instead of a raw code.
#[tokio::test]
#[allow(clippy::too_many_lines)] // One CLI process lifecycle against one mock server.
async fn cli_ergonomics_usage_exit_code_name_lookup_and_friendly_errors() {
    async fn login() -> impl IntoResponse {
        (
            [(
                "set-cookie",
                "tally_session=ergonomics-canary; HttpOnly; Secure; SameSite=Lax",
            )],
            Json(json!({"user":{"role":"admin"}})),
        )
    }
    let posted: Arc<std::sync::Mutex<Vec<Value>>> = Arc::default();
    let sink = posted.clone();
    let app = Router::new()
        .route("/api/v1/auth/login", post(login))
        .route(
            "/api/v1/tally/registry/providers",
            get(|| async {
                Json(json!([
                    {"provider_id":"6d46aaaa-0000-4000-8000-000000000001","key":"openai","name":"OpenAI"},
                    {"provider_id":"6d46aaaa-0000-4000-8000-000000000002","key":"ai21","name":"AI21 Labs"}
                ]))
            }),
        )
        .route(
            "/api/v1/tally/registry/sanctions",
            post(move |Json(body): Json<Value>| {
                let sink = sink.clone();
                async move {
                    sink.lock().unwrap().push(body);
                    Json(json!({"ok":true}))
                }
            }),
        )
        .route(
            "/api/v1/tally/registry/mcp",
            get(|| async { Json(json!({"catalog_version":"1"})) }),
        )
        .route(
            "/api/v1/tally/registry/mcp/sanctions",
            post(|| async {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({"code":"mcp_entity_not_discovered"})),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let directory = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let login = execute(
        &origin,
        directory.path(),
        &[
            "login",
            "--email",
            "operator@example.test",
            "--password-stdin",
        ],
        Some("pw\n"),
    )
    .await;
    assert!(login.status.success());

    let usage = execute(&origin, directory.path(), &["bogus"], None).await;
    assert_eq!(usage.status.code(), Some(2), "usage errors exit 2");
    let stderr = String::from_utf8_lossy(&usage.stderr);
    assert!(
        stderr.starts_with("error: unrecognized subcommand"),
        "{stderr}"
    );
    assert!(!stderr.contains("Error: error:"), "{stderr}");

    let decided = execute(
        &origin,
        directory.path(),
        &["decide", "provider", "openai", "deny", "--yes"],
        None,
    )
    .await;
    assert!(
        decided.status.success(),
        "{}",
        String::from_utf8_lossy(&decided.stderr)
    );
    assert_eq!(
        posted.lock().unwrap()[0]["provider_ids"][0],
        "6d46aaaa-0000-4000-8000-000000000001"
    );
    let unknown = execute(
        &origin,
        directory.path(),
        &["decide", "provider", "nope", "deny", "--yes"],
        None,
    )
    .await;
    assert!(!unknown.status.success());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("No provider matches \"nope\""));

    let mcp = execute(
        &origin,
        directory.path(),
        &["mcp-decide", "missing", "deny", "--yes"],
        None,
    )
    .await;
    let stderr = String::from_utf8_lossy(&mcp.stderr);
    assert!(stderr.contains("has not been discovered"), "{stderr}");
    assert!(stderr.contains("tallyd cli registry mcp"), "{stderr}");

    let help = execute(&origin, directory.path(), &["--help"], None).await;
    let help = String::from_utf8_lossy(&help.stdout);
    for line in help
        .lines()
        .filter(|l| l.starts_with("  ") && !l.starts_with("   "))
    {
        let words: Vec<&str> = line.split_whitespace().collect();
        assert!(words.len() > 1, "subcommand without help text: {line}");
    }
    server.abort();
}
