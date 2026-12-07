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
    assert!(stderr.contains("tally registry mcp"), "{stderr}");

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

// ---- command-line failures: connection errors, --ca-cert, origin, server codes, session storage,
// ---- ranges, exit codes. Each runs the real binary; messages must name the URL or path involved.

/// Arguments, expected status text, required phrases, forbidden phrases.
type Case<'a> = (&'a [&'a str], &'a str, &'a [&'a str], &'a [&'a str]);

fn private_dir() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    directory
}

/// Runs `tally` with exactly these arguments and extra environment.
async fn tally(args: &[&str], envs: &[(&str, &str)], input: Option<&str>) -> std::process::Output {
    use tokio::io::AsyncWriteExt;
    let mut command = Command::new(env!("CARGO_BIN_EXE_tally"));
    command
        .args(args)
        .env_remove("TALLY_CLIENT_URL")
        .env_remove("TALLY_SESSION_FILE")
        .env_remove("TALLY_JSON_ERRORS")
        .env_remove("TALLY_CA_CERT")
        // Never read a server remembered on the developer's machine; tests that need one set
        // XDG_STATE_HOME themselves.
        .env(
            "XDG_STATE_HOME",
            std::env::temp_dir().join("tally-tests-without-saved-state"),
        )
        .envs(envs.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    if let Some(input) = input {
        stdin.write_all(input.as_bytes()).await.unwrap();
    }
    drop(stdin);
    child.wait_with_output().await.unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

async fn spawn(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    (
        origin,
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() }),
    )
}

/// A server with a working login that counts login and logout requests.
fn login_app(logins: &Arc<AtomicUsize>, logouts: &Arc<AtomicUsize>) -> Router {
    let (a, b) = (logins.clone(), logouts.clone());
    Router::new()
        .route(
            "/api/v1/auth/login",
            post(move || {
                let a = a.clone();
                async move {
                    a.fetch_add(1, Ordering::SeqCst);
                    (
                        [("set-cookie", "tally_session=fresh-canary; HttpOnly; Secure")],
                        Json(json!({"user":{"role":"admin"}})),
                    )
                }
            }),
        )
        .route(
            "/api/v1/auth/logout",
            post(move |headers: HeaderMap| {
                let b = b.clone();
                async move {
                    assert_eq!(headers["cookie"], "tally_session=fresh-canary");
                    b.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"signed_out":true}))
                }
            }),
        )
}

async fn sign_in(origin: &str, session: &std::path::Path) {
    let out = tally(
        &[
            "--url",
            origin,
            "--session-file",
            session.to_str().unwrap(),
            "login",
            "--email",
            "a@example.test",
            "--password-stdin",
        ],
        &[],
        Some("pw\n"),
    )
    .await;
    assert!(out.status.success(), "{}", text(&out.stderr));
}

/// R1: a closed port and an HTTPS URL pointed at a plain-HTTP port each name the URL, and a
/// connection failure exits 3.
#[tokio::test]
async fn connection_failures_name_the_url_and_exit_3() {
    let directory = private_dir();
    let session = directory.path().join("session.json");
    let session = session.to_str().unwrap();
    // A port nothing listens on.
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let url = format!("https://127.0.0.1:{closed}");
    let out = tally(
        &[
            "--url",
            &url,
            "--session-file",
            session,
            "login",
            "--email",
            "a@b.test",
            "--password-stdin",
        ],
        &[],
        Some("pw\n"),
    )
    .await;
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{stderr}");
    assert!(stderr.contains("Nothing is listening at"), "{stderr}");
    assert!(stderr.contains(&url), "{stderr}");
    assert!(!stderr.contains("Could not reach Tally; check"), "{stderr}");

    // TLS to a port that answers plain HTTP.
    let (plain, server) = spawn(Router::new().fallback(|| async { Json(json!({})) })).await;
    let tls_url = plain.replacen("http://", "https://", 1);
    let out = tally(
        &[
            "--url",
            &tls_url,
            "--session-file",
            session,
            "login",
            "--email",
            "a@b.test",
            "--password-stdin",
        ],
        &[],
        Some("pw\n"),
    )
    .await;
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{stderr}");
    assert!(stderr.contains("did not answer with TLS"), "{stderr}");
    assert!(
        stderr.contains(&tls_url) && stderr.contains(&plain),
        "{stderr}"
    );
    server.abort();
}

/// R1: a server that accepts the connection and never answers hits the 30 second limit.
#[tokio::test]
async fn a_server_that_never_answers_times_out_with_the_30_second_limit() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let hold = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream); // never read, never answer
        }
    });
    let directory = private_dir();
    let session = directory.path().join("session.json");
    let started = std::time::Instant::now();
    let out = tally(
        &[
            "--url",
            &url,
            "--session-file",
            session.to_str().unwrap(),
            "login",
            "--email",
            "a@b.test",
            "--password-stdin",
        ],
        &[],
        Some("pw\n"),
    )
    .await;
    let stderr = text(&out.stderr);
    assert!(started.elapsed().as_secs() >= 29, "gave up early");
    assert_eq!(out.status.code(), Some(3), "{stderr}");
    assert!(stderr.contains("within the 30 second limit"), "{stderr}");
    assert!(stderr.contains("may still have completed"), "{stderr}");
    assert!(stderr.contains(&url), "{stderr}");
    hold.abort();
}

/// R2: a bad `--ca-cert` is reported with its path before anything else happens, and never as a
/// connection error.
#[tokio::test]
async fn a_bad_ca_cert_names_the_file_and_never_looks_like_a_connection_error() {
    let directory = private_dir();
    let session = directory.path().join("session.json");
    let junk = directory.path().join("junk.pem");
    std::fs::write(&junk, "this is not a certificate\n").unwrap();
    let empty = directory.path().join("empty.pem");
    std::fs::write(&empty, "").unwrap();
    let key_only = directory.path().join("key.pem");
    std::fs::write(
        &key_only,
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();
    let missing = directory.path().join("missing.pem");
    for (path, expected) in [
        (&junk, "is not a PEM certificate"),
        (&empty, "is not a PEM certificate"),
        (&key_only, "is not a PEM certificate"),
        (&missing, "cannot read"),
        (&directory.path().to_path_buf(), "cannot read"),
    ] {
        let shown = path.to_str().unwrap();
        // Port 9 is never reached: validation comes first.
        let out = tally(
            &[
                "--url",
                "https://127.0.0.1:9",
                "--ca-cert",
                shown,
                "--session-file",
                session.to_str().unwrap(),
                "whoami",
            ],
            &[],
            None,
        )
        .await;
        let stderr = text(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{shown}: {stderr}");
        assert!(stderr.contains(shown), "names the path: {stderr}");
        assert!(stderr.contains(expected), "{shown}: {stderr}");
        assert!(
            !stderr.contains("reach") && !stderr.contains("Nothing is listening"),
            "{stderr}"
        );
    }
}

/// R3: the origin mismatch reads for a command line and has no doubled period or policy sentence.
#[tokio::test]
async fn an_origin_mismatch_is_explained_for_the_command_line() {
    let app = Router::new().route(
        "/api/v1/auth/login",
        post(|headers: HeaderMap| async move {
            let seen = headers["origin"].to_str().unwrap().to_owned();
            (
                StatusCode::FORBIDDEN,
                Json(json!({"error": format!("Invalid request origin. Open Tally at https://localhost:2357 (this page is at {seen}), or set TALLY_URL to the address you use.")})),
            )
        }),
    );
    let (origin, server) = spawn(app).await;
    let directory = private_dir();
    let session = directory.path().join("session.json");
    let out = tally(
        &[
            "--url",
            &origin,
            "--session-file",
            session.to_str().unwrap(),
            "login",
            "--email",
            "a@b.test",
            "--password-stdin",
        ],
        &[],
        Some("pw\n"),
    )
    .await;
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(5), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "HTTP 403: Tally expects requests for https://localhost:2357 but --url is {origin}; use the address Tally was configured with"
        )),
        "{stderr}"
    );
    assert!(!stderr.contains(".."), "doubled period: {stderr}");
    assert!(!stderr.contains("account or host policy"), "{stderr}");
    assert!(!stderr.contains("this page"), "browser wording: {stderr}");
    server.abort();

    // An older server answers with the bare phrase.
    let app = Router::new().route(
        "/api/v1/auth/login",
        post(|| async {
            (
                StatusCode::FORBIDDEN,
                Json(json!({"error":"Invalid request origin"})),
            )
        }),
    );
    let (origin, server) = spawn(app).await;
    let out = tally(
        &[
            "--url",
            &origin,
            "--session-file",
            session.to_str().unwrap(),
            "login",
            "--email",
            "a@b.test",
            "--password-stdin",
        ],
        &[],
        Some("pw\n"),
    )
    .await;
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains(&format!("--url {origin}")) && stderr.contains("TALLY_URL"),
        "{stderr}"
    );
    assert!(!stderr.contains("account or host policy"), "{stderr}");
    server.abort();
}

/// R4: server codes become sentences, keep the HTTP status, and an unknown code is shown raw.
#[tokio::test]
#[allow(clippy::too_many_lines)] // One table of codes against one mock server.
async fn server_codes_are_translated_with_the_status_and_unknown_codes_stay_raw() {
    fn reject(status: StatusCode, code: &'static str) -> impl IntoResponse {
        (status, Json(json!({"code": code})))
    }
    let (logins, logouts) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let app = login_app(&logins, &logouts)
        .route(
            "/api/v1/tally/connectors/{id}/sync",
            post(|| async { reject(StatusCode::NOT_FOUND, "connector_job_not_found") }),
        )
        .route(
            "/api/v1/tally/connectors/{id}/schedule-state",
            post(|| async { reject(StatusCode::NOT_FOUND, "connector_job_not_found") }),
        )
        .route(
            "/api/v1/tally/connectors/{id}/runs",
            get(|| async { reject(StatusCode::NOT_FOUND, "connector_not_found") }),
        )
        .route(
            "/api/v1/tally/ai-inventory/{key}",
            get(|| async { reject(StatusCode::NOT_FOUND, "inventory_item_not_found") }),
        )
        .route(
            "/api/v1/tally/registry/sanctions",
            post(|| async {
                reject(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "registry_provider_domain_missing",
                )
            }),
        )
        .route(
            "/api/v1/tally/findings",
            get(|| async { reject(StatusCode::IM_A_TEAPOT, "some_future_code") }),
        )
        .route(
            "/api/v1/tally/overview",
            get(|| async { reject(StatusCode::SERVICE_UNAVAILABLE, "dependency_unavailable") }),
        );
    let (origin, server) = spawn(app).await;
    let directory = private_dir();
    let session = directory.path().join("session.json");
    let session = session.to_str().unwrap();
    sign_in(&origin, directory.path().join("session.json").as_path()).await;
    let id = "11111111-1111-4111-8111-111111111111";
    let provider = "6d46aaaa-0000-4000-8000-000000000001";
    let cases: [Case; 8] = [
        (
            &["sync", id],
            "HTTP 404",
            &[
                "That connector has no schedule or does not exist",
                "tally connectors",
            ],
            &["job"],
        ),
        (
            &["pause", id, "--yes"],
            "HTTP 404",
            &["That connector has no schedule or does not exist"],
            &["job"],
        ),
        (
            &["history", id],
            "HTTP 404",
            &["That connector does not exist"],
            &["job"],
        ),
        (
            &["ai", "nope"],
            "HTTP 404",
            &["That AI inventory item was not found", "tally ai`"],
            &[],
        ),
        (
            &["ai-item", "nope"],
            "HTTP 404",
            &["That AI inventory item was not found", "tally ai`"],
            &[],
        ),
        (
            &["decide", "provider", provider, "deny", "--yes"],
            "HTTP 422",
            &["no domain recorded"],
            &[],
        ),
        (&["findings"], "HTTP 418", &["some_future_code"], &["That "]),
        (
            &["overview"],
            "HTTP 503",
            &["Tally could not reach one of its own services"],
            &["job"],
        ),
    ];
    for (args, status, wanted, unwanted) in cases {
        let mut full = vec!["--url", origin.as_str(), "--session-file", session];
        full.extend_from_slice(args);
        let out = tally(&full, &[], None).await;
        let stderr = text(&out.stderr);
        assert_eq!(out.status.code(), Some(5), "{args:?}: {stderr}");
        assert!(stderr.contains(status), "{args:?}: {stderr}");
        for want in wanted {
            assert!(stderr.contains(want), "{args:?}: {stderr}");
        }
        for not in unwanted {
            assert!(
                !stderr.contains(not),
                "{args:?} must not say {not:?}: {stderr}"
            );
        }
        assert!(
            !stderr.contains("credential") && !stderr.contains("canary"),
            "{stderr}"
        );
    }
    server.abort();
}

/// R5: an unsafe or read-only session folder is found before the password is read or sent.
#[cfg(unix)]
#[tokio::test]
async fn login_checks_the_session_folder_before_sending_the_password() {
    use std::os::unix::fs::PermissionsExt;
    let (logins, logouts) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (origin, server) = spawn(login_app(&logins, &logouts)).await;
    let parent = private_dir();

    let open = parent.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
    let session = open.join("session.json");
    let out = tally(
        &[
            "--url",
            &origin,
            "--session-file",
            session.to_str().unwrap(),
            "login",
            "--email",
            "a@b.test",
            "--password-stdin",
        ],
        &[],
        Some("password-canary\n"),
    )
    .await;
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(open.to_str().unwrap()),
        "names the folder: {stderr}"
    );
    assert!(
        stderr.contains(&format!("chmod 700 {}", open.display())),
        "{stderr}"
    );
    assert!(!stderr.contains("canary"), "{stderr}");
    assert_eq!(
        logins.load(Ordering::SeqCst),
        0,
        "no login request may be sent"
    );

    let readonly = parent.path().join("readonly");
    std::fs::create_dir(&readonly).unwrap();
    std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::File::create(readonly.join("probe")).is_ok() {
        return; // running as root: a read-only folder is still writable, nothing to assert
    }
    let session = readonly.join("session.json");
    let out = tally(
        &[
            "--url",
            &origin,
            "--session-file",
            session.to_str().unwrap(),
            "login",
            "--email",
            "a@b.test",
            "--password-stdin",
        ],
        &[],
        Some("password-canary\n"),
    )
    .await;
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "cannot write the session file in {}",
            readonly.display()
        )),
        "{stderr}"
    );
    assert!(stderr.contains("Permission denied"), "{stderr}");
    assert!(
        !stderr.contains(&format!("{}/.tmp", readonly.display())),
        "raw temporary-file path leaked: {stderr}"
    );
    assert_eq!(
        logins.load(Ordering::SeqCst),
        0,
        "no login request may be sent"
    );
    std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o700)).unwrap();
    server.abort();
}

/// R5: if saving still fails after a successful sign-in, the new session is revoked and the
/// message says so.
#[cfg(unix)]
#[tokio::test]
async fn a_session_that_cannot_be_saved_after_sign_in_is_revoked() {
    use std::os::unix::fs::PermissionsExt;
    let (logins, logouts) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let folder = private_dir();
    let session = folder.path().join("session.json");
    // The folder is private and writable when the command starts; the server makes it read-only
    // while the sign-in is in flight, the way a disk or policy change could.
    let (a, b, path) = (logins.clone(), logouts.clone(), folder.path().to_path_buf());
    let app = Router::new()
        .route(
            "/api/v1/auth/login",
            post(move || {
                let (a, path) = (a.clone(), path.clone());
                async move {
                    a.fetch_add(1, Ordering::SeqCst);
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500))
                        .unwrap();
                    (
                        [("set-cookie", "tally_session=fresh-canary; HttpOnly")],
                        Json(json!({"user":{}})),
                    )
                }
            }),
        )
        .route(
            "/api/v1/auth/logout",
            post(move |headers: HeaderMap| {
                let b = b.clone();
                async move {
                    assert_eq!(headers["cookie"], "tally_session=fresh-canary");
                    b.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"signed_out":true}))
                }
            }),
        );
    let (origin, server) = spawn(app).await;
    let out = tally(
        &[
            "--url",
            &origin,
            "--session-file",
            session.to_str().unwrap(),
            "login",
            "--email",
            "a@b.test",
            "--password-stdin",
        ],
        &[],
        Some("pw\n"),
    )
    .await;
    std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    if logins.load(Ordering::SeqCst) == 1 && out.status.success() {
        return; // running as root: the read-only folder was still writable
    }
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "signed in to {origin}, but the session could not be saved"
        )),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "cannot write the session file in {}",
            folder.path().display()
        )),
        "{stderr}"
    );
    assert!(
        stderr.contains("The new session was signed out again"),
        "{stderr}"
    );
    assert!(
        !stderr.contains(&format!("{}/.tmp", folder.path().display())),
        "{stderr}"
    );
    assert!(!stderr.contains("canary"), "{stderr}");
    assert_eq!(
        logouts.load(Ordering::SeqCst),
        1,
        "the new session must be revoked"
    );
    assert!(!session.exists());
    server.abort();
}

/// R6: range errors say what is allowed instead of printing the integer type's maximum.
#[tokio::test]
async fn range_errors_say_what_is_allowed() {
    let cases: [(&[&str], &str); 4] = [
        (&["events", "--page", "0"], "must be 1 or more"),
        (&["events", "--page-size", "0"], "must be between 1 and 200"),
        (&["scan", "--interval", "1"], "must be between 15 and 3600"),
        (&["events", "--page", "abc"], "is not a whole number"),
    ];
    for (args, expected) in cases {
        let mut full = vec!["--url", "https://127.0.0.1:9"];
        full.extend_from_slice(args);
        let out = tally(&full, &[], None).await;
        let stderr = text(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
        assert!(
            !stderr.contains("18446744073709551615"),
            "{args:?}: {stderr}"
        );
    }
}

/// R7/R8: exit codes by failure kind, and `--json-errors` / `TALLY_JSON_ERRORS` output.
#[tokio::test]
#[allow(clippy::too_many_lines)] // Every failure kind against one mock server.
async fn exit_codes_and_json_errors_follow_the_failure_kind() {
    let (logins, logouts) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let app = login_app(&logins, &logouts)
        .route(
            "/api/v1/auth/status",
            get(|| async {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error":"unauthenticated"})),
                )
            }),
        )
        .route(
            "/api/v1/tally/findings",
            get(|| async {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({"code":"finding_not_found"})),
                )
            }),
        )
        .route(
            "/api/v1/tally/overview",
            get(|| async { Json(json!({"ok":true})) }),
        )
        .route(
            "/api/v1/tally/connectors",
            get(|| async {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error":"Session expired"})),
                )
            }),
        );
    let (origin, server) = spawn(app).await;
    let directory = private_dir();
    let session = directory.path().join("session.json");
    let session_arg = session.to_str().unwrap();

    // Not signed in: 4.
    let out = tally(
        &["--url", &origin, "--session-file", session_arg, "overview"],
        &[],
        None,
    )
    .await;
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(4), "{stderr}");
    assert!(
        stderr.contains(&origin) && stderr.contains(session_arg) && stderr.contains("login"),
        "{stderr}"
    );

    sign_in(&origin, &session).await;
    // Success: 0. Rejected by the server: 5. Server says sign in again: 4.
    let out = tally(
        &["--url", &origin, "--session-file", session_arg, "overview"],
        &[],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    let out = tally(
        &["--url", &origin, "--session-file", session_arg, "findings"],
        &[],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(5), "{}", text(&out.stderr));
    let out = tally(
        &["--url", &origin, "--session-file", session_arg, "whoami"],
        &[],
        None,
    )
    .await;
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(4), "{stderr}");
    assert!(
        stderr.contains("HTTP 401") && stderr.contains("tally login"),
        "{stderr}"
    );

    // Default stderr is text; --json-errors and the environment variable give one JSON object.
    assert!(!text(&out.stderr).trim_start().starts_with('{'));
    let out = tally(
        &[
            "--url",
            &origin,
            "--session-file",
            session_arg,
            "--json-errors",
            "findings",
        ],
        &[],
        None,
    )
    .await;
    let stderr = text(&out.stderr);
    let error: Value = serde_json::from_str(stderr.trim())
        .unwrap_or_else(|_| panic!("not one JSON object: {stderr}"));
    assert_eq!(error["error"]["kind"], "server");
    assert_eq!(error["error"]["status"], 404);
    assert_eq!(error["error"]["code"], "finding_not_found");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("That finding was not found")
    );
    assert_eq!(out.status.code(), Some(5));
    // A sentence in the server's `error` field is not a machine code.
    let out = tally(
        &[
            "--url",
            &origin,
            "--session-file",
            session_arg,
            "--json-errors",
            "connectors",
        ],
        &[],
        None,
    )
    .await;
    let error: Value = serde_json::from_str(text(&out.stderr).trim()).unwrap();
    assert!(error["error"]["code"].is_null(), "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Session expired"),
        "{error}"
    );
    let out = tally(
        &["--url", &origin, "--session-file", session_arg, "whoami"],
        &[("TALLY_JSON_ERRORS", "1")],
        None,
    )
    .await;
    let error: Value = serde_json::from_str(text(&out.stderr).trim()).unwrap();
    assert_eq!(
        (
            error["error"]["kind"].as_str(),
            error["error"]["status"].as_u64()
        ),
        (Some("auth"), Some(401))
    );
    assert_eq!(out.status.code(), Some(4));
    server.abort();

    // Cannot reach: kind "connect", status and code null, exit 3.
    let out = tally(
        &[
            "--url",
            &origin,
            "--session-file",
            session_arg,
            "--json-errors",
            "overview",
        ],
        &[],
        None,
    )
    .await;
    let error: Value = serde_json::from_str(text(&out.stderr).trim()).unwrap();
    assert_eq!(error["error"]["kind"], "connect");
    assert!(error["error"]["status"].is_null() && error["error"]["code"].is_null());
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains(&origin)
    );
    assert_eq!(out.status.code(), Some(3));
}

/// An expired local session and a server that has revoked the cookie both say to sign in again.
#[tokio::test]
async fn an_expired_or_revoked_session_says_to_sign_in_again() {
    let app = Router::new()
        .route(
            "/api/v1/tally/overview",
            get(|| async {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error":"unauthenticated"})),
                )
            }),
        )
        .route(
            "/api/v1/auth/status",
            get(|| async { Json(json!({"user":null,"first_user_registration_open":false})) }),
        );
    let (origin, server) = spawn(app).await;
    let directory = private_dir();
    let session = directory.path().join("session.json");
    let write = |expires: &str| {
        std::fs::write(
            &session,
            json!({"origin":origin,"cookie":"tally_session=old-canary","expires_at":expires})
                .to_string(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&session, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    };
    write("2020-01-01T00:00:00Z");
    let out = tally(
        &[
            "--url",
            &origin,
            "--session-file",
            session.to_str().unwrap(),
            "overview",
        ],
        &[],
        None,
    )
    .await;
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(4), "{stderr}");
    assert!(
        stderr.contains("expired on 2020-01-01") && stderr.contains("tally login"),
        "{stderr}"
    );
    assert!(stderr.contains(&origin), "{stderr}");
    write("2099-01-01T00:00:00Z");
    // The status endpoint answers a revoked cookie with 200 and no user; whoami must not
    // print that as if it were a result.
    let out = tally(
        &[
            "--url",
            &origin,
            "--session-file",
            session.to_str().unwrap(),
            "whoami",
        ],
        &[],
        None,
    )
    .await;
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(4), "{stderr}");
    assert!(text(&out.stdout).is_empty(), "{}", text(&out.stdout));
    assert!(
        stderr.contains(&origin)
            && stderr.contains("no longer accepts the saved session")
            && stderr.contains("tally login"),
        "{stderr}"
    );
    let out = tally(
        &[
            "--url",
            &origin,
            "--session-file",
            session.to_str().unwrap(),
            "overview",
        ],
        &[],
        None,
    )
    .await;
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(4), "{stderr}");
    assert!(
        stderr.contains("HTTP 401") && stderr.contains("Sign in again with `tally login`"),
        "{stderr}"
    );
    assert!(!stderr.contains("canary"), "{stderr}");
    server.abort();
}

/// Odd responses: 503, an empty body, non-JSON, an HTML error from a proxy, and over 16 MiB
/// (declared and streamed). Each names the URL it refers to.
#[tokio::test]
#[allow(clippy::too_many_lines)] // One table of bad responses.
async fn odd_responses_are_reported_with_the_url() {
    let (logins, logouts) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let big = "x".repeat(17 * 1024 * 1024);
    let app = login_app(&logins, &logouts)
        .route("/api/v1/tally/overview", get(|| async { StatusCode::OK }))
        .route(
            "/api/v1/tally/findings",
            get(|| async { (StatusCode::OK, "<html>not tally</html>") }),
        )
        .route(
            "/api/v1/tally/connectors",
            get(|| async { (StatusCode::BAD_GATEWAY, "<html>502 Bad Gateway</html>") }),
        )
        .route(
            "/api/v1/tally/registry/providers",
            get(move || {
                let big = big.clone();
                async move { (StatusCode::OK, big) }
            }),
        )
        .route(
            "/api/v1/tally/connectors/capabilities",
            get(|| async {
                let chunks = (0..17).map(|_| {
                    Ok::<_, std::io::Error>(axum::body::Bytes::from(vec![b' '; 1024 * 1024]))
                });
                axum::body::Body::from_stream(futures_stream(chunks))
            }),
        );
    let (origin, server) = spawn(app).await;
    let directory = private_dir();
    let session = directory.path().join("session.json");
    sign_in(&origin, &session).await;
    let session = session.to_str().unwrap();
    let run = |args: Vec<&'static str>| {
        let (origin, session) = (origin.clone(), session.to_owned());
        async move {
            let mut full = vec!["--url", origin.as_str(), "--session-file", session.as_str()];
            full.extend(args);
            text(&tally(&full, &[], None).await.stderr)
        }
    };
    // An empty success body is printed as JSON null, not an error.
    let out = tally(
        &["--url", &origin, "--session-file", session, "overview"],
        &[],
        None,
    )
    .await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout).trim(), "null");
    let stderr = run(vec!["findings"]).await;
    assert!(
        stderr.contains(&format!(
            "{origin}/api/v1/tally/findings did not return JSON"
        )),
        "{stderr}"
    );
    let stderr = run(vec!["connectors"]).await;
    assert!(
        stderr.contains("HTTP 502")
            && stderr.contains(&format!(
                "{origin}/api/v1/tally/connectors did not send a Tally error body"
            )),
        "{stderr}"
    );
    // Declared too large up front, and streamed without a declared length.
    for (args, path) in [
        (
            vec!["registry", "providers"],
            "/api/v1/tally/registry/providers",
        ),
        (
            vec!["capabilities"],
            "/api/v1/tally/connectors/capabilities",
        ),
    ] {
        let stderr = run(args).await;
        assert!(
            stderr.contains("larger than 16 MiB") && stderr.contains(&format!("{origin}{path}")),
            "{stderr}"
        );
    }
    server.abort();
}

fn futures_stream<
    I: Iterator<Item = Result<axum::body::Bytes, std::io::Error>> + Send + 'static,
>(
    items: I,
) -> impl futures_util::Stream<Item = Result<axum::body::Bytes, std::io::Error>> + Send + 'static {
    futures_util::stream::iter(items)
}

/// `tally ... | head`: the reader closes the pipe early, which ends quietly with 141 (128 +
/// SIGPIPE) instead of an "Error: Broken pipe" message.
#[tokio::test]
async fn a_closed_output_pipe_ends_quietly() {
    use tokio::io::AsyncReadExt;
    let (logins, logouts) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let big = json!({"items": (0..60_000).map(|i| format!("row-{i:08}")).collect::<Vec<_>>()});
    let app = login_app(&logins, &logouts).route(
        "/api/v1/tally/findings",
        get(move || {
            let big = big.clone();
            async move { Json(big) }
        }),
    );
    let (origin, server) = spawn(app).await;
    let directory = private_dir();
    let session = directory.path().join("session.json");
    sign_in(&origin, &session).await;
    let mut child = Command::new(env!("CARGO_BIN_EXE_tally"))
        .args([
            "--url",
            &origin,
            "--session-file",
            session.to_str().unwrap(),
            "findings",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut first = [0_u8; 16];
    stdout.read_exact(&mut first).await.unwrap();
    drop(stdout);
    let out = child.wait_with_output().await.unwrap();
    assert_eq!(out.status.code(), Some(141), "{}", text(&out.stderr));
    assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
    server.abort();
}

/// `session-import` reads a host cookie from stdin, proves it against the server, and only then
/// saves it; malformed input and a refused cookie save nothing.
#[tokio::test]
#[allow(clippy::too_many_lines)] // Malformed, refused and accepted cookies against one mock server.
async fn session_import_checks_the_cookie_before_saving_it() {
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let sink = seen.clone();
    let app = Router::new().route(
        "/api/v1/tally/overview",
        get(move |headers: HeaderMap| {
            let sink = sink.clone();
            async move {
                let cookie = headers
                    .get("cookie")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                sink.lock().unwrap().push(cookie.clone());
                if cookie == "host_session=good-canary; csrf=abc" {
                    (StatusCode::OK, Json(json!({"ok":true})))
                } else {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({"error":"Invalid request origin"})),
                    )
                }
            }
        }),
    );
    let (origin, server) = spawn(app).await;
    let directory = private_dir();
    let session = directory.path().join("session.json");
    let session_arg = session.to_str().unwrap();
    let import = |input: &'static str| {
        let (origin, session_arg) = (origin.clone(), session_arg.to_owned());
        async move {
            tally(
                &[
                    "--url",
                    &origin,
                    "--session-file",
                    &session_arg,
                    "session-import",
                    "--hours",
                    "2",
                ],
                &[],
                Some(input),
            )
            .await
        }
    };
    // Malformed input never reaches the server.
    for bad in [
        "",
        "no equals sign here\n",
        "name=va lue\n",
        "a=\"quoted\"\n",
    ] {
        let out = import(bad).await;
        let stderr = text(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{bad:?}: {stderr}");
        assert!(
            stderr.contains("did not hold a usable cookie"),
            "{bad:?}: {stderr}"
        );
        assert!(!session.exists());
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "malformed input must not be sent"
    );
    // A cookie the server refuses (here as a wrong origin) is not saved.
    let out = import("host_session=wrong; csrf=abc\n").await;
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(5), "{stderr}");
    assert!(
        stderr.contains(&format!("not accepted by {origin}"))
            && stderr.contains("nothing was saved"),
        "{stderr}"
    );
    assert!(
        stderr.contains("HTTP 403") && stderr.contains(&format!("--url {origin}")),
        "{stderr}"
    );
    assert!(!session.exists());
    assert!(
        !stderr.contains("wrong"),
        "the cookie value must not be echoed: {stderr}"
    );
    // A good cookie is saved, private, and used by later commands.
    let out = import("host_session=good-canary; csrf=abc\n").await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let saved: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(saved["saved"], true);
    assert!(!text(&out.stdout).contains("canary"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&session).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let out = tally(
        &["--url", &origin, "--session-file", session_arg, "overview"],
        &[],
        None,
    )
    .await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    server.abort();
}

/// Commands that need no server: templates, completions, and checking a configure file.
#[tokio::test]
async fn offline_commands_work_without_a_server() {
    let nowhere = ["--url", "http://127.0.0.1:1"];
    let out = tally(
        &[&nowhere[..], &["connectors", "template", "litellm"]].concat(),
        &[],
        None,
    )
    .await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let template: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(template["source_kind"], "litellm_api");
    assert_eq!(template["acknowledge_source_access"], true);
    assert_eq!(template["interval_seconds"], 300);

    let out = tally(
        &[&nowhere[..], &["connectors", "template", "generic_dns"]].concat(),
        &[],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("imported from export files") && stderr.contains("tui"),
        "{stderr}"
    );

    // Piped, the type list is JSON.
    let out = tally(
        &[&nowhere[..], &["connectors", "template"]].concat(),
        &[],
        None,
    )
    .await;
    let types: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        types
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["id"] == "litellm")
    );

    let out = tally(&["completions", "bash"], &[], None).await;
    assert!(
        text(&out.stdout).contains("_tally"),
        "{}",
        text(&out.stderr)
    );
}

/// `configure --dry-run` checks the file with no server and no sign-in, and masks secrets.
#[tokio::test]
async fn configure_dry_run_checks_the_file_offline() {
    let nowhere = ["--url", "http://127.0.0.1:1"];
    let directory = private_dir();
    let file = directory.path().join("connector.json");
    let file_arg = file.to_str().unwrap();
    for (body, expected) in [
        (
            json!({"source_kind":"litellm_api","interval_seconds":300,"acknowledge_source_access":true,"api_key":"<API Key>"}),
            "placeholder",
        ),
        (
            json!({"interval_seconds":300,"acknowledge_source_access":true}),
            "source_kind",
        ),
        (
            json!({"source_kind":"litellm_api","interval_seconds":300,"acknowledge_source_access":false}),
            "acknowledge_source_access",
        ),
        (
            json!({"source_kind":"litellm_api","interval_seconds":0,"acknowledge_source_access":true}),
            "interval_seconds",
        ),
    ] {
        std::fs::write(&file, body.to_string()).unwrap();
        let out = tally(
            &[
                &nowhere[..],
                &["configure", "--file", file_arg, "--dry-run"],
            ]
            .concat(),
            &[],
            None,
        )
        .await;
        assert_eq!(out.status.code(), Some(1), "{body}");
        assert!(
            text(&out.stderr).contains(expected),
            "{body}: {}",
            text(&out.stderr)
        );
    }
    std::fs::write(
        &file,
        json!({"source_kind":"litellm_api","base_url":"http://localhost:4000","api_key":"sk-canary-secret","interval_seconds":300,"acknowledge_source_access":true}).to_string(),
    )
    .unwrap();
    let out = tally(
        &[
            &nowhere[..],
            &["configure", "--file", file_arg, "--dry-run"],
        ]
        .concat(),
        &[],
        None,
    )
    .await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["valid"], true);
    assert_eq!(report["saved"], false);
    assert_ne!(
        report["configuration"]["api_key"], "sk-canary-secret",
        "secrets are masked"
    );
    assert!(!text(&out.stdout).contains("sk-canary-secret"));
}

/// A server offering browser sign-in: it asks for approval for a while, then hands over a session.
fn device_app(
    polls: &Arc<AtomicUsize>,
    waiting_polls: usize,
    verdict: StatusCode,
    path: &'static str,
) -> Router {
    let polls = polls.clone();
    Router::new()
        .route(
            "/api/v1/auth/device",
            post(move |Json(body): Json<Value>| async move {
                assert!(body.get("label").is_some(), "the computer's name is sent");
                Json(json!({
                    "device_code": "d".repeat(64),
                    "user_code": "WDJB-MJHT",
                    "verification_path": path,
                    "expires_in": 600,
                    "interval": 1
                }))
            }),
        )
        .route(
            "/api/v1/auth/device/token",
            post(move |Json(body): Json<Value>| {
                let polls = polls.clone();
                async move {
                    assert_eq!(body["device_code"], "d".repeat(64));
                    let seen = polls.fetch_add(1, Ordering::SeqCst);
                    if seen < waiting_polls {
                        return (StatusCode::ACCEPTED, Json(json!({"status":"pending"}))).into_response();
                    }
                    if verdict != StatusCode::OK {
                        return (verdict, Json(json!({"error":"no"}))).into_response();
                    }
                    (
                        [("set-cookie", "tally_session=browser-canary; HttpOnly; Secure; SameSite=Lax")],
                        Json(json!({"user":{"display_name":"Ada","role":"admin","email":"ada@example.test"}})),
                    )
                        .into_response()
                }
            }),
        )
}

/// `login --browser` shows a link and a code, waits while the person approves, then saves the
/// session; no password is asked for or sent.
#[tokio::test]
async fn login_through_the_browser_waits_for_approval_then_saves_the_session() {
    let polls = Arc::new(AtomicUsize::new(0));
    let (origin, server) = spawn(device_app(
        &polls,
        2,
        StatusCode::OK,
        "/connect-terminal?code=WDJB-MJHT",
    ))
    .await;
    let directory = private_dir();
    let out = execute(
        &origin,
        directory.path(),
        &["login", "--browser", "--no-browser", "--no-scan"],
        None,
    )
    .await;
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains(&format!("{origin}/connect-terminal?code=WDJB-MJHT")),
        "the link is shown: {stderr}"
    );
    assert!(stderr.contains("Your code is WDJB-MJHT"), "{stderr}");
    assert!(
        !stderr.to_lowercase().contains("password"),
        "no password is asked for: {stderr}"
    );
    assert_eq!(
        polls.load(Ordering::SeqCst),
        3,
        "two waits, then the session"
    );
    let saved = std::fs::read_to_string(directory.path().join("session.json")).unwrap();
    assert!(saved.contains("browser-canary"), "the session is saved");
    assert!(
        !text(&out.stdout).contains("browser-canary"),
        "the session never reaches the screen"
    );
    assert!(!stderr.contains("browser-canary"));
    server.abort();
}

/// Denying in the browser ends the wait with a sentence, saves nothing and exits non-zero.
#[tokio::test]
async fn a_denied_browser_sign_in_says_so_and_saves_nothing() {
    let polls = Arc::new(AtomicUsize::new(0));
    let (origin, server) = spawn(device_app(
        &polls,
        1,
        StatusCode::FORBIDDEN,
        "/connect-terminal?code=WDJB-MJHT",
    ))
    .await;
    let directory = private_dir();
    let out = execute(
        &origin,
        directory.path(),
        &["login", "--browser", "--no-browser", "--no-scan"],
        None,
    )
    .await;
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(stderr.contains("denied in the browser"), "{stderr}");
    assert!(!stderr.contains("HTTP 403"), "no status codes: {stderr}");
    assert!(!directory.path().join("session.json").exists());
    server.abort();
}

/// An expired link is explained, not shown as an HTTP error.
#[tokio::test]
async fn an_expired_browser_sign_in_asks_to_run_the_command_again() {
    let polls = Arc::new(AtomicUsize::new(0));
    let (origin, server) = spawn(device_app(
        &polls,
        0,
        StatusCode::GONE,
        "/connect-terminal?code=WDJB-MJHT",
    ))
    .await;
    let directory = private_dir();
    let out = execute(
        &origin,
        directory.path(),
        &["login", "--browser", "--no-browser", "--no-scan"],
        None,
    )
    .await;
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("expired") && stderr.contains("again"),
        "{stderr}"
    );
    assert!(!directory.path().join("session.json").exists());
    server.abort();
}

/// A link that does not stay on the server is never shown or opened, and nothing is polled.
#[tokio::test]
async fn a_sign_in_link_pointing_elsewhere_is_refused() {
    let polls = Arc::new(AtomicUsize::new(0));
    let (origin, server) = spawn(device_app(
        &polls,
        0,
        StatusCode::OK,
        "//evil.example/connect",
    ))
    .await;
    let directory = private_dir();
    let out = execute(
        &origin,
        directory.path(),
        &["login", "--browser", "--no-browser", "--no-scan"],
        None,
    )
    .await;
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(!stderr.contains("evil.example"), "never shown: {stderr}");
    assert_eq!(polls.load(Ordering::SeqCst), 0);
    server.abort();
}

/// An older Tally without browser sign-in: asking for the browser explains it.
#[tokio::test]
async fn an_older_server_without_browser_sign_in_is_explained() {
    let (origin, server) = spawn(Router::new()).await;
    let directory = private_dir();
    let out = execute(
        &origin,
        directory.path(),
        &["login", "--browser", "--no-browser", "--no-scan"],
        None,
    )
    .await;
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("cannot sign in through the browser yet")
            && stderr.contains("email and password"),
        "{stderr}"
    );
    server.abort();
}

/// The password way is untouched: with an email it never contacts the browser routes.
#[tokio::test]
async fn an_email_keeps_the_password_sign_in_and_never_asks_for_the_browser() {
    let (logins, logouts) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let polls = Arc::new(AtomicUsize::new(0));
    let app = login_app(&logins, &logouts).merge(device_app(
        &polls,
        0,
        StatusCode::OK,
        "/connect-terminal?code=WDJB-MJHT",
    ));
    let (origin, server) = spawn(app).await;
    let directory = private_dir();
    let out = execute(
        &origin,
        directory.path(),
        &[
            "login",
            "--email",
            "ada@example.test",
            "--password-stdin",
            "--no-scan",
        ],
        Some("pw\n"),
    )
    .await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(logins.load(Ordering::SeqCst), 1);
    assert_eq!(polls.load(Ordering::SeqCst), 0);
    // The two ways cannot be combined.
    let both = execute(
        &origin,
        directory.path(),
        &["login", "--browser", "--password"],
        None,
    )
    .await;
    assert_eq!(both.status.code(), Some(2), "{}", text(&both.stderr));
    server.abort();
}

/// `login` remembers the server, so later commands need no --url; `status` reports where the
/// address came from and exits 3 when the server cannot be reached and 4 when not signed in.
#[tokio::test]
async fn login_remembers_the_server_and_status_reports_it() {
    let (logins, logouts) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let app = login_app(&logins, &logouts)
        .route(
            "/api/v1/auth/status",
            get(|| async { Json(json!({"user":{"display_name":"Ada","role":"admin","email":"ada@example.test"}})) }),
        )
        .route(
            "/api/v1/tally/health/ready",
            get(|| async { Json(json!({"status":"healthy"})) }),
        );
    let (origin, server) = spawn(app).await;
    let state = private_dir();
    let state_env = [("XDG_STATE_HOME", state.path().to_str().unwrap())];

    // Not signed in yet: reachable, but exit 4.
    let out = tally(&["--url", &origin, "status"], &state_env, None).await;
    assert_eq!(out.status.code(), Some(4), "{}", text(&out.stderr));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["connection"]["reachable"], true);
    assert_eq!(report["session"]["signed_in"], false);

    let out = tally(
        &[
            "--url",
            &origin,
            "login",
            "--email",
            "ada@example.test",
            "--password-stdin",
        ],
        &state_env,
        Some("pw\n"),
    )
    .await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let remembered = std::fs::read_to_string(state.path().join("godel-tally/client.json")).unwrap();
    assert!(remembered.contains(&origin), "{remembered}");

    // No --url: the remembered server is used, and status says so.
    let out = tally(&["status"], &state_env, None).await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["server"]["url"], origin.as_str());
    assert_eq!(report["server"]["source"], "remembered");
    assert_eq!(report["session"]["signed_in"], true);
    assert_eq!(report["session"]["user"]["display_name"], "Ada");

    // An explicit address wins over the remembered one; nothing listening there is exit 3.
    let out = tally(&["--url", "http://127.0.0.1:1", "status"], &state_env, None).await;
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["server"]["source"], "given");
    assert_eq!(report["connection"]["reachable"], false);
    server.abort();
}

fn refs(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

/// Connectors can be named by ID prefix, exact name or a unique part of the name; `sync --wait`
/// reports the run's outcome; a change without a terminal asks for --yes.
#[tokio::test]
async fn connectors_show_rejects_an_id_no_connector_has() {
    const KNOWN: &str = "11111111-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    let (logins, logouts) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let app = login_app(&logins, &logouts).route(
        "/api/v1/tally/connectors",
        get(|| async {
            Json(json!({"items":[
                {"connector_instance_id":KNOWN,"friendly_name":"Corporate proxy","health":"healthy"}
            ],"jobs":[]}))
        }),
    );
    let (origin, _server) = spawn(app).await;
    let directory = private_dir();
    let session = directory.path().join("session.json");
    sign_in(&origin, &session).await;
    let show = |id: &'static str| {
        vec![
            "--url".to_owned(),
            origin.clone(),
            "--session-file".to_owned(),
            session.to_str().unwrap().to_owned(),
            "connectors".to_owned(),
            "show".to_owned(),
            id.to_owned(),
        ]
    };
    // A well-formed ID that no connector has is an error, not a record full of nulls.
    let out = tally(
        &refs(&show("99999999-cccc-4ccc-8ccc-cccccccccccc")),
        &[],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stdout));
    assert!(
        text(&out.stderr).contains("No connector matches"),
        "{}",
        text(&out.stderr)
    );
    let out = tally(&refs(&show(KNOWN)), &[], None).await;
    assert!(out.status.success(), "{}", text(&out.stderr));
}

#[tokio::test]
async fn connectors_resolve_by_prefix_or_name_and_sync_waits_for_the_outcome() {
    const PROXY: &str = "11111111-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const DNS: &str = "11112222-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    let synced = Arc::new(AtomicUsize::new(0));
    let deleted = Arc::new(AtomicUsize::new(0));
    let (logins, logouts) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (s1, s2, d1) = (synced.clone(), synced.clone(), deleted.clone());
    let app = login_app(&logins, &logouts)
        .route(
            "/api/v1/tally/connectors",
            get(move || {
                let polled = if s1.load(Ordering::SeqCst) > 0 {
                    "2026-01-01T00:05:00Z"
                } else {
                    "2026-01-01T00:00:00Z"
                };
                async move {
                    Json(json!({"items":[
                        {"connector_instance_id":PROXY,"friendly_name":"Corporate proxy","health":"healthy","last_poll_at":polled},
                        {"connector_instance_id":DNS,"friendly_name":"Corporate DNS","health":"healthy","last_poll_at":"2026-01-01T00:00:00Z"}
                    ],"jobs":[]}))
                }
            }),
        )
        .route(
            &format!("/api/v1/tally/connectors/{PROXY}/sync"),
            post(move || {
                s2.fetch_add(1, Ordering::SeqCst);
                async { Json(json!({"queued":true})) }
            }),
        )
        .route(
            &format!("/api/v1/tally/connectors/{PROXY}/runs"),
            get(|| async { Json(json!({"items":[{"status":"succeeded","records_read":5,"accepted":4}]})) }),
        )
        .route(
            &format!("/api/v1/tally/connectors/{PROXY}/schedule-state"),
            post(|| async { Json(json!({"paused":true})) }),
        )
        .route(
            &format!("/api/v1/tally/connectors/{PROXY}"),
            axum::routing::delete(move || {
                d1.fetch_add(1, Ordering::SeqCst);
                async { Json(json!({"deleted":true})) }
            }),
        );
    let (origin, server) = spawn(app).await;
    let directory = private_dir();
    let session = directory.path().join("session.json");
    sign_in(&origin, &session).await;
    let base = [
        "--url",
        origin.as_str(),
        "--session-file",
        session.to_str().unwrap(),
    ];
    let run = |args: &[&'static str]| -> Vec<String> {
        base.iter().chain(args).map(|s| (*s).to_owned()).collect()
    };

    // An 8-character prefix, then --wait follows the run to its outcome.
    let out = tally(
        &refs(&run(&["sync", "11111111", "--wait", "--timeout", "10"])),
        &[],
        None,
    )
    .await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["run"]["records_read"], 5);
    assert_eq!(result["connector"]["connector_instance_id"], PROXY);

    // A name, in any case.
    let out = tally(&refs(&run(&["sync", "corporate proxy"])), &[], None).await;
    assert!(out.status.success(), "{}", text(&out.stderr));

    // A prefix shared by two connectors is refused, naming both.
    let out = tally(&refs(&run(&["sync", "1111"])), &[], None).await;
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("matches 2 connectors") && stderr.contains("Corporate DNS"),
        "{stderr}"
    );

    // A unique part of a name; without a terminal a change needs --yes.
    let out = tally(&refs(&run(&["pause", "proxy"])), &[], None).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("--yes"), "{}", text(&out.stderr));
    let out = tally(&refs(&run(&["pause", "proxy", "--yes"])), &[], None).await;
    assert!(out.status.success(), "{}", text(&out.stderr));

    let out = tally(
        &refs(&run(&["connectors", "delete", PROXY, "--yes"])),
        &[],
        None,
    )
    .await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(deleted.load(Ordering::SeqCst), 1);

    let out = tally(&refs(&run(&["sync", "nothing-like-this"])), &[], None).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("No connector matches"),
        "{}",
        text(&out.stderr)
    );
    server.abort();
}

/// The help lists the commands people use, and nothing else; every older name still works.
#[tokio::test]
async fn help_lists_only_the_essential_commands_and_old_names_still_run() {
    let help = text(&tally(&["--help"], &[], None).await.stdout);
    let commands: Vec<&str> = help
        .lines()
        .skip_while(|line| !line.starts_with("Commands:"))
        .skip(1)
        .take_while(|line| line.starts_with("  "))
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert_eq!(
        commands,
        [
            "login",
            "logout",
            "status",
            "overview",
            "ai",
            "events",
            "connectors",
            "decide",
            "scan",
            "start",
            "stop",
            "restart",
            "tui",
            "help"
        ],
        "{help}"
    );
    for hidden in [
        "ai-inventory",
        "mcp-decide",
        "whoami",
        "history",
        "findings",
    ] {
        let out = tally(&[hidden, "--help"], &[], None).await;
        assert!(out.status.success(), "{hidden} must still exist");
    }
    let sync = text(
        &tally(&["connectors", "sync", "--help"], &[], None)
            .await
            .stdout,
    );
    assert!(sync.contains("--wait"), "{sync}");
    let decide = text(&tally(&["decide", "--help"], &[], None).await.stdout);
    assert!(decide.contains("mcp"), "{decide}");
}
