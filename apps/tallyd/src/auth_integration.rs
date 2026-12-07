//! Run only against an empty disposable database:
//! ```sh
//! TALLY_AUTH_TEST_DATABASE_URL=postgres://... TALLY_URL=https://tally.example.test \
//! cargo test -p tallyd auth_integration -- --ignored
//! ```
use std::sync::Arc;

use reqwest::{Client, Response};
use serde_json::{Value, json};
use sqlx::PgPool;
use tally_config::SecretCipher;
use tally_store_postgres::PostgresStore;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::auth;

struct Api {
    base: String,
    http: Client,
}
impl Api {
    async fn call(&self, method: &str, path: &str, cookie: &str, body: Value) -> Response {
        self.http
            .request(method.parse().unwrap(), format!("{}{path}", self.base))
            .header("origin", &self.base)
            // Browsers may send unrelated cookies before the session in another field.
            .header("cookie", "unrelated=fixture")
            .header("cookie", cookie)
            .json(&body)
            .send()
            .await
            .unwrap()
    }
    async fn login(&self, email: &str, password: &str) -> String {
        cookie(
            self.call(
                "POST",
                "/api/v1/auth/login",
                "",
                json!({"email":email,"password":password}),
            )
            .await,
        )
    }
}
#[allow(clippy::needless_pass_by_value)] // Consume the response after reading its session header.
fn cookie(response: Response) -> String {
    assert_eq!(response.status(), 200);
    let value = response.headers()["set-cookie"].to_str().unwrap();
    assert!(value.contains("HttpOnly; Secure; SameSite=Lax"));
    value.split(';').next().unwrap().to_owned()
}
async fn body(response: Response) -> Value {
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

async fn smtp_sink() -> (
    u16,
    tokio::sync::mpsc::Receiver<String>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, receiver) = tokio::sync::mpsc::channel(16);
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let sender = sender.clone();
            tokio::spawn(async move {
                let (read, mut write) = stream.into_split();
                let mut lines = BufReader::new(read).lines();
                write
                    .write_all(b"220 localhost test SMTP\r\n")
                    .await
                    .unwrap();
                let mut data = false;
                let mut message = String::new();
                while let Some(line) = lines.next_line().await.unwrap() {
                    if data && line != "." {
                        message.push_str(&line);
                        message.push('\n');
                        continue;
                    }
                    let reply = if data {
                        data = false;
                        sender.send(message.clone()).await.unwrap();
                        "250 accepted\r\n"
                    } else if line.starts_with("EHLO") {
                        "250-localhost\r\n250 8BITMIME\r\n"
                    } else if line == "DATA" {
                        data = true;
                        "354 send message\r\n"
                    } else if line == "QUIT" {
                        "221 bye\r\n"
                    } else {
                        "250 OK\r\n"
                    };
                    write.write_all(reply.as_bytes()).await.unwrap();
                    if line == "QUIT" {
                        break;
                    }
                }
            });
        }
    });
    (port, receiver, task)
}

#[tokio::test]
#[ignore = "requires an empty disposable PostgreSQL database and TALLY_URL"]
#[allow(clippy::too_many_lines)]
async fn auth_integration() {
    let url = std::env::var("TALLY_AUTH_TEST_DATABASE_URL").unwrap();
    assert_eq!(
        crate::email::public_url().as_deref(),
        Some("https://tally.example.test")
    );
    let pool = PgPool::connect(&url).await.unwrap();
    let tables: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        tables, 0,
        "Use an empty disposable database, never an existing installation"
    );
    let store = Arc::new(PostgresStore::connect(&url).await.unwrap());
    store.migrate().await.unwrap();
    let mut migrations = sqlx::migrate!("./migrations");
    migrations.dangerous_set_table_name("tally_auth_migrations");
    migrations.run(&pool).await.unwrap();
    let state = Arc::new(auth::AuthState {
        pool: pool.clone(),
        cipher: SecretCipher::from_bytes([7; 32]),
        collector_import_token: "collector-fixture".into(),
        http: Client::new(),
        throttle: Arc::default(),
    });
    let tally = tally_api::state_from_store(store.clone(), state.cipher.clone())
        .await
        .unwrap();
    let host = tally_upgrade::HostService {
        router: axum::Router::new().route(
            "/upgrade",
            axum::routing::get(|| async { axum::Json(json!({"status": "not_started"})) }),
        ),
        workspace_token: "a".repeat(64),
    };
    let scim = tally_api::scim::router(tally.clone());
    let directory_admin = tally_api::scim::admin_routes(tally.clone());
    let app = tally_api::router(tally)
        .merge(directory_admin)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth::require_session,
        ))
        .merge(scim)
        .merge(auth::router(state.clone()))
        .merge(crate::host::router(state.clone(), &host));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Api {
        base: format!("http://{}", listener.local_addr().unwrap()),
        http: Client::new(),
    };
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Every currently registered Tally API route rejects an anonymous request.
    // Derive paths from the actual route declarations so additions join this audit.
    for source in [include_str!("../../../crates/tally-api/src/lib.rs")] {
        for part in source.split(".route(").skip(1) {
            let Some(path) = part.split('"').nth(1) else {
                continue;
            };
            if !path.starts_with("/api/v1/tally/") || path.contains("/health/") {
                continue;
            }
            let mut path = path.to_owned();
            while let Some(start) = path.find('{') {
                let end = path[start..].find('}').unwrap() + start;
                path.replace_range(start..=end, "00000000-0000-0000-0000-000000000001");
            }
            // Select the declared method for each route.
            let method = if part.split(')').next().unwrap_or("").contains("get(") {
                "GET"
            } else {
                "POST"
            };
            let response = api.call(method, &path, "", json!({})).await;
            assert_eq!(response.status(), 401, "anonymous {method} {path}");
        }
    }
    assert_eq!(
        api.call("GET", "/api/v1/tally/health/live", "", json!({}))
            .await
            .status(),
        200
    );
    for path in ["me", "users", "email"] {
        assert_eq!(
            api.call("GET", &format!("/api/v1/auth/{path}"), "", json!({}))
                .await
                .status(),
            401
        );
    }
    for (path, input) in [
        (
            "/api/v1/auth/me",
            json!({"first_name":"Test","last_name":"User"}),
        ),
        (
            "/api/v1/auth/me/password",
            json!({"current_password":"old-password","new_password":"new-password-123"}),
        ),
        (
            "/api/v1/auth/invitations",
            json!({"email":"new@example.test"}),
        ),
        (
            "/api/v1/auth/email",
            json!({"provider":"smtp","enabled":true,"from_email":"a@example.test"}),
        ),
        ("/api/v1/auth/email/test", json!({"to":"a@example.test"})),
        (
            "/api/v1/auth/users/00000000-0000-0000-0000-000000000001",
            json!({"disabled":true}),
        ),
        (
            "/api/v1/auth/users/00000000-0000-0000-0000-000000000001/name",
            json!({"first_name":"Test","last_name":"User"}),
        ),
        (
            "/api/v1/auth/users/00000000-0000-0000-0000-000000000001/password-reset",
            json!({}),
        ),
    ] {
        assert_eq!(
            api.call("POST", path, "", input).await.status(),
            401,
            "anonymous {path}"
        );
    }
    let status = body(api.call("GET", "/api/v1/auth/status", "", json!({})).await).await;
    assert_eq!(status["first_user_registration_open"], true);
    assert_eq!(status["email_configured"], false);
    assert!(status["user"].is_null());
    let invalid_session = body(
        api.call(
            "GET",
            "/api/v1/auth/status",
            &format!("tally_session={}", "0".repeat(64)),
            json!({}),
        )
        .await,
    )
    .await;
    assert!(invalid_session["user"].is_null());
    let registration = |email: &str| json!({"email":email,"first_name":"Test","last_name":"User","password":"initial-password-123"});
    // Only one concurrent first-user registration may become administrator.
    let (one, two) = tokio::join!(
        api.call(
            "POST",
            "/api/v1/auth/register",
            "",
            registration("admin@example.test")
        ),
        api.call(
            "POST",
            "/api/v1/auth/register",
            "",
            registration("other@example.test")
        )
    );
    let (admin_email, admin_cookie) = if one.status() == 200 {
        assert_eq!(two.status(), 403);
        ("admin@example.test", cookie(one))
    } else {
        assert_eq!(one.status(), 403);
        ("other@example.test", cookie(two))
    };
    let status_response = api
        .call("GET", "/api/v1/auth/status", &admin_cookie, json!({}))
        .await;
    assert_eq!(status_response.headers()["cache-control"], "no-store");
    let signed_in_status = body(status_response).await;
    assert_eq!(signed_in_status["user"]["email"], admin_email);
    assert_eq!(signed_in_status["user"]["role"], "admin");
    assert!(signed_in_status["user"].get("password_hash").is_none());
    for path in ["sso", "sso/start", "sso/callback", "oidc"] {
        assert_eq!(
            api.call(
                "GET",
                &format!("/api/v1/auth/{path}"),
                &admin_cookie,
                json!({})
            )
            .await
            .status(),
            404
        );
    }
    let admin_me = body(
        api.call("GET", "/api/v1/auth/me", &admin_cookie, json!({}))
            .await,
    )
    .await;
    assert_eq!(admin_me["user"]["role"], "admin");
    let invitation = body(
        api.call(
            "POST",
            "/api/v1/auth/invitations",
            &admin_cookie,
            json!({"email":"member@example.test"}),
        )
        .await,
    )
    .await;
    let invite = invitation["invite_url"]
        .as_str()
        .unwrap()
        .split("#invite=")
        .nth(1)
        .unwrap();
    let mut member_registration = registration("member@example.test");
    member_registration["invitation_token"] = json!(invite);
    let member = cookie(
        api.call(
            "POST",
            "/api/v1/auth/register",
            "",
            member_registration.clone(),
        )
        .await,
    );
    assert_eq!(
        api.call("POST", "/api/v1/auth/register", "", member_registration)
            .await
            .status(),
        403
    );
    let member_me = body(api.call("GET", "/api/v1/auth/me", &member, json!({})).await).await;
    assert_eq!(member_me["user"]["role"], "member");
    let member_id = member_me["user"]["id"].as_str().unwrap();
    for (session, expected) in [("", 401), (&member, 403), (&admin_cookie, 200)] {
        assert_eq!(
            api.call(
                "GET",
                "/api/v1/tally/directory/connections",
                session,
                json!({})
            )
            .await
            .status(),
            expected
        );
    }
    for (method, path) in [
        ("POST", "/api/v1/tally/directory/connections"),
        (
            "POST",
            "/api/v1/tally/directory/connections/00000000-0000-0000-0000-000000000001/token",
        ),
        (
            "DELETE",
            "/api/v1/tally/directory/connections/00000000-0000-0000-0000-000000000001",
        ),
    ] {
        assert_eq!(
            api.call(method, path, &member, json!({"name":"Denied"}))
                .await
                .status(),
            403
        );
    }
    assert_eq!(
        api.call(
            "GET",
            "/api/v1/tally/scim/v2/Users",
            &admin_cookie,
            json!({})
        )
        .await
        .status(),
        401
    );

    let before_accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM tally_auth_users")
        .fetch_one(&pool)
        .await
        .unwrap();
    let issued = api
        .call(
            "POST",
            "/api/v1/tally/directory/connections",
            &admin_cookie,
            json!({"name":"Provisioning test"}),
        )
        .await;
    assert_eq!(issued.status(), 201);
    let issued: Value = issued.json().await.unwrap();
    let provisioned = api.http.post(format!("{}/api/v1/tally/scim/v2/Users",api.base))
        .bearer_auth(issued["token"].as_str().unwrap())
        .json(&json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"employee@example.test","active":true}))
        .send().await.unwrap();
    assert_eq!(provisioned.status(), 201);
    let after_accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM tally_auth_users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(before_accounts, after_accounts);
    assert_eq!(
        api.http
            .get(format!("{}/api/v1/tally/overview", api.base))
            .bearer_auth(issued["token"].as_str().unwrap())
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    for (session, expected) in [("", 401), (&member, 403), (&admin_cookie, 200)] {
        assert_eq!(
            api.call("GET", "/api/upgrade/status", session, json!({}))
                .await
                .status()
                .as_u16(),
            expected
        );
    }
    assert_eq!(
        api.call("GET", "/api/v1/tally/overview", &member, json!({}))
            .await
            .status(),
        200
    );
    // Terminal controls use the same native session, origin and admin boundary as the GUI.
    let source = uuid::Uuid::now_v7();
    let installation = store
        .get_or_create_installation_identity()
        .await
        .unwrap()
        .installation_id;
    store
        .register_connector(
            installation,
            source,
            &tally_connectors::nextdns_api_descriptor(),
        )
        .await
        .unwrap();
    store.put_connector_job(&tally_store_postgres::ConnectorJobSpec {
        job_id: uuid::Uuid::now_v7(), connector_instance_id: source,
        mode: tally_store_postgres::ConnectorJobMode::Scheduled,
        status: tally_store_postgres::ConnectorJobStatus::Paused,
        schedule_seconds: Some(3600), next_run_at: None,
        config_refs: json!({"kind":"nextdns_api_v1","profile_id":"fixture-profile","initial_backfill_seconds":"3600"}),
        credentials: None, updated_at: chrono::Utc::now(),
    }).await.unwrap();
    let schedule_path = format!("/api/v1/tally/connectors/{source}/schedule-state");
    assert_eq!(
        api.call("POST", &schedule_path, &member, json!({"paused":false}))
            .await
            .status(),
        403
    );
    assert_eq!(
        api.http
            .post(format!("{}{schedule_path}", api.base))
            .header("cookie", &admin_cookie)
            .json(&json!({"paused":false}))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let enabled = body(
        api.call(
            "POST",
            &schedule_path,
            &admin_cookie,
            json!({"paused":false}),
        )
        .await,
    )
    .await;
    assert_eq!(enabled["status"], "enabled");
    let paused = body(
        api.call(
            "POST",
            &schedule_path,
            &admin_cookie,
            json!({"paused":true}),
        )
        .await,
    )
    .await;
    assert_eq!(paused["status"], "paused");
    let history_path = format!("/api/v1/tally/connectors/{source}/runs");
    assert_eq!(
        body(api.call("GET", &history_path, &member, json!({})).await).await["items"],
        json!([])
    );
    assert_eq!(
        api.call(
            "GET",
            &format!("{history_path}?limit=0"),
            &member,
            json!({})
        )
        .await
        .status(),
        400
    );
    store
        .delete_connector(installation, source, chrono::Utc::now())
        .await
        .unwrap();

    for path in [
        "/api/v1/auth/users",
        "/api/v1/auth/email",
        "/api/v1/tally/audit",
        "/api/v1/tally/data",
        "/api/v1/tally/connectors/00000000-0000-0000-0000-000000000001/configuration",
    ] {
        assert_eq!(
            api.call("GET", path, &member, json!({})).await.status(),
            403,
            "member {path}"
        );
    }
    assert_eq!(
        api.call(
            "POST",
            "/api/v1/auth/email",
            &member,
            json!({"provider":"resend","enabled":true,"from_email":"a@example.test"})
        )
        .await
        .status(),
        403
    );
    assert_eq!(
        api.http
            .post(format!("{}/api/v1/auth/logout", api.base))
            .header("cookie", &member)
            .header("origin", "https://attacker.example")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    // Malformed or unsuccessful sign-in cannot preserve a previous session.
    assert_eq!(
        api.call("POST", "/api/v1/auth/login", &member, json!({}))
            .await
            .status(),
        400
    );
    assert_eq!(
        api.call("GET", "/api/v1/tally/overview", &member, json!({}))
            .await
            .status(),
        401
    );
    let member = api
        .login("member@example.test", "initial-password-123")
        .await;
    assert_eq!(
        api.call(
            "POST",
            "/api/v1/auth/login",
            &member,
            json!({"email":"member@example.test","password":"incorrect"})
        )
        .await
        .status(),
        401
    );
    assert_eq!(
        api.call("GET", "/api/v1/tally/overview", &member, json!({}))
            .await
            .status(),
        401
    );
    for _ in 0..4 {
        assert_eq!(
            api.call(
                "POST",
                "/api/v1/auth/login",
                "",
                json!({"email":"member@example.test","password":"incorrect"})
            )
            .await
            .status(),
            401
        );
    }
    // Five failures pause this client for this email only; the account itself is not locked,
    // so a stranger guessing wrong cannot keep the real user out.
    let paused = api
        .call(
            "POST",
            "/api/v1/auth/login",
            "",
            json!({"email":"member@example.test","password":"initial-password-123"}),
        )
        .await;
    assert_eq!(paused.status(), 429);
    // BUG-038: clients and the console need to know when to retry (RFC 9110).
    let retry_after = paused.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!((1..=15 * 60).contains(&retry_after), "{retry_after}");
    // BUG-063: failures and the pause are audited once each (rate limited), with an address and
    // an email hash but never the email or a password.
    for action in ["auth.sign_in_failed", "auth.sign_in_throttled"] {
        let rows: Vec<serde_json::Value> =
            sqlx::query_scalar("SELECT detail FROM audit_log WHERE action = $1")
                .bind(action)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(rows.len(), 1, "{action}: {rows:?}");
        let text = rows[0].to_string();
        assert!(
            rows[0]["client"].is_string() && rows[0]["email_hash"].is_string(),
            "{text}"
        );
        assert!(
            !text.contains("member@example.test") && !text.contains("incorrect"),
            "{text}"
        );
    }
    let locked: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
        "SELECT locked_until FROM tally_auth_users WHERE email = 'member@example.test'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        locked, None,
        "per-client failures must not lock the account"
    );
    state.throttle.clear();
    let member = api
        .login("member@example.test", "initial-password-123")
        .await;
    // Roles: invitations can grant administrator access, and the last administrator stays.
    let admin_id = body(
        api.call("GET", "/api/v1/auth/me", &admin_cookie, json!({}))
            .await,
    )
    .await["user"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        api.call(
            "POST",
            &format!("/api/v1/auth/users/{admin_id}/role"),
            &admin_cookie,
            json!({"role":"member"})
        )
        .await
        .status(),
        409
    );
    let invited = body(
        api.call(
            "POST",
            "/api/v1/auth/invitations",
            &admin_cookie,
            json!({"email":"second-admin@example.test","role":"admin"}),
        )
        .await,
    )
    .await;
    assert_eq!(invited["role"], "admin");
    let pending = body(
        api.call("GET", "/api/v1/auth/invitations", &admin_cookie, json!({}))
            .await,
    )
    .await;
    assert!(
        pending["invitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["email"] == "second-admin@example.test" && i["role"] == "admin")
    );
    assert_eq!(
        api.call(
            "DELETE",
            &format!(
                "/api/v1/auth/invitations/{}",
                invited["id"].as_str().unwrap()
            ),
            &admin_cookie,
            json!({})
        )
        .await
        .status(),
        204
    );
    let revoked_token = invited["invite_url"]
        .as_str()
        .unwrap()
        .split("#invite=")
        .nth(1)
        .unwrap();
    assert_eq!(
        api.call(
            "POST",
            "/api/v1/auth/register",
            "",
            json!({"email":"second-admin@example.test","first_name":"Second","last_name":"Admin","password":"revoked-invite-pass-91","invitation_token":revoked_token})
        )
        .await
        .status(),
        403
    );
    // Weak passwords are refused even when long enough.
    let weak = body(
        api.call(
            "POST",
            "/api/v1/auth/invitations",
            &admin_cookie,
            json!({"email":"weak@example.test"}),
        )
        .await,
    )
    .await;
    let weak_token = weak["invite_url"]
        .as_str()
        .unwrap()
        .split("#invite=")
        .nth(1)
        .unwrap();
    for password in ["            ", "passwordpassword", "weak@example.test1"] {
        assert_eq!(
            api.call(
                "POST",
                "/api/v1/auth/register",
                "",
                json!({"email":"weak@example.test","first_name":"Weak","last_name":"Password","password":password,"invitation_token":weak_token})
            )
            .await
            .status(),
            400,
            "{password:?} must be refused"
        );
    }
    // Account actions are attributed to the signed-in administrator.
    let audit = body(
        api.call("GET", "/api/v1/tally/audit", &admin_cookie, json!({}))
            .await,
    )
    .await;
    let entries = audit["items"].as_array().unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e["action"] == "auth.invitation.revoked" && e["actor"] == admin_email)
    );
    assert!(entries.iter().any(|e| e["action"] == "auth.signed_in"));
    // Selected audit deletion must retain a receipt attributed to the caller.
    body(
        api.call(
            "POST",
            "/api/v1/tally/data/delete",
            &admin_cookie,
            json!({"scopes":["audit_logs"],"confirmation":"DELETE SELECTED DATA"}),
        )
        .await,
    )
    .await;
    let after_delete = body(
        api.call("GET", "/api/v1/tally/audit", &admin_cookie, json!({}))
            .await,
    )
    .await;
    let receipt = after_delete["items"].as_array().unwrap();
    assert_eq!(receipt.len(), 1);
    assert_eq!(receipt[0]["action"], "data.deleted");
    assert_eq!(receipt[0]["actor"], admin_email);
    assert!(
        receipt[0]["detail"]["audit_entries_deleted"]
            .as_u64()
            .unwrap()
            > 0
    );
    // Empty content is invalid input, never a payload-size error.
    for data in ["", " \n\t"] {
        let empty = api
            .call(
                "POST",
                "/api/v1/tally/imports/preview",
                &admin_cookie,
                json!({"adapter":"nextdns","checkpoint":"qa-empty","data":data}),
            )
            .await;
        assert_eq!(empty.status(), 422);
        assert_eq!(empty.json::<Value>().await.unwrap()["code"], "import_empty");
    }
    // Anonymous callers are refused before request bodies are parsed.
    assert_eq!(
        api.call("POST", "/api/v1/auth/invitations", "", json!({}))
            .await
            .status(),
        401
    );

    let (smtp_port, mut mail, smtp_task) = smtp_sink().await;
    let smtp = json!({"provider":"smtp","enabled":true,"from_email":"tally@example.test","settings":{"host":"127.0.0.1","port":smtp_port.to_string(),"security":"none"}});
    body(
        api.call("POST", "/api/v1/auth/email", &admin_cookie, smtp.clone())
            .await,
    )
    .await;
    // Simultaneous requests send only one link, always using the configured URL.
    let (one, two) = tokio::join!(
        api.call(
            "POST",
            "/api/v1/auth/password-reset/request",
            "",
            json!({"email":"member@example.test"})
        ),
        api.call(
            "POST",
            "/api/v1/auth/password-reset/request",
            "",
            json!({"email":"member@example.test"})
        )
    );
    assert_eq!(body(one).await, body(two).await);
    let message = tokio::time::timeout(std::time::Duration::from_secs(5), mail.recv())
        .await
        .unwrap()
        .unwrap();
    let message = message.replace("=\n", "").replace("=3D", "=");
    let token = message
        .split("https://tally.example.test/reset-password#token=")
        .nth(1)
        .unwrap()
        .chars()
        .take(64)
        .collect::<String>();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), mail.recv())
            .await
            .is_err()
    );
    let reset = json!({"token":token,"new_password":"replacement-password-123"});
    assert_eq!(
        api.call(
            "POST",
            "/api/v1/auth/password-reset/confirm",
            "",
            reset.clone()
        )
        .await
        .status(),
        204
    );
    assert_eq!(
        api.call("POST", "/api/v1/auth/password-reset/confirm", "", reset)
            .await
            .status(),
        400
    );
    assert_eq!(
        api.call("GET", "/api/v1/auth/me", &member, json!({}))
            .await
            .status(),
        401
    );
    assert_eq!(
        api.call(
            "POST",
            "/api/v1/auth/login",
            "",
            json!({"email":"member@example.test","password":"initial-password-123"})
        )
        .await
        .status(),
        401
    );
    let member = api
        .login("member@example.test", "replacement-password-123")
        .await;
    // Disable saved email and verify that self-service reset requests stop.
    let mut disabled = smtp;
    disabled["enabled"] = json!(false);
    body(
        api.call("POST", "/api/v1/auth/email", &admin_cookie, disabled)
            .await,
    )
    .await;
    assert_eq!(
        api.call(
            "POST",
            "/api/v1/auth/password-reset/request",
            "",
            json!({"email":"member@example.test"})
        )
        .await
        .status(),
        503
    );
    let issued = body(
        api.call(
            "POST",
            &format!("/api/v1/auth/users/{member_id}/password-reset"),
            &admin_cookie,
            json!({}),
        )
        .await,
    )
    .await;
    let pending = issued["reset_url"]
        .as_str()
        .unwrap()
        .split("#token=")
        .nth(1)
        .unwrap();
    assert_eq!(api.call("POST", "/api/v1/auth/me/password", &member, json!({"current_password":"incorrect-password-123","new_password":"changed-password-123"})).await.status(), 400);
    assert_eq!(
        api.call("GET", "/api/v1/auth/me", &member, json!(null))
            .await
            .status(),
        200
    );
    assert_eq!(api.call("POST", "/api/v1/auth/me/password", &member, json!({"current_password":"replacement-password-123","new_password":"changed-password-123"})).await.status(), 204);
    assert_eq!(
        api.call(
            "POST",
            "/api/v1/auth/password-reset/confirm",
            "",
            json!({"token":pending,"new_password":"unwanted-password-123"})
        )
        .await
        .status(),
        400
    );
    let config = json!({"provider":"resend","enabled":true,"from_email":"tally@example.test","secrets":{"api_key":"fixture-secret-never-send"}});
    let view = body(
        api.call("POST", "/api/v1/auth/email", &admin_cookie, config)
            .await,
    )
    .await;
    assert!(!view.to_string().contains("fixture-secret-never-send"));
    let encrypted: Vec<u8> = sqlx::query_scalar("SELECT secret_ciphertext FROM tally_email_config")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&encrypted).contains("fixture-secret-never-send"));
    assert_eq!(
        api.call(
            "POST",
            &format!("/api/v1/auth/users/{member_id}"),
            &admin_cookie,
            json!({"disabled":true})
        )
        .await
        .status(),
        204
    );
    assert_eq!(
        api.call("GET", "/api/v1/auth/me", &member, json!({}))
            .await
            .status(),
        401
    );
    // Browser sign-in for the terminal: ask, approve in the web console, collect a session.
    state.throttle.clear();
    let started = body(
        api.call(
            "POST",
            "/api/v1/auth/device",
            "",
            json!({"label":"test-laptop"}),
        )
        .await,
    )
    .await;
    let device = started["device_code"].as_str().unwrap().to_owned();
    let code = started["user_code"].as_str().unwrap().to_owned();
    assert_eq!(device.len(), 64);
    assert_eq!(
        started["verification_path"],
        format!("/connect-terminal?code={code}")
    );
    let collect = |device: &str| {
        api.call(
            "POST",
            "/api/v1/auth/device/token",
            "",
            json!({"device_code":device}),
        )
    };
    assert_eq!(collect(&device).await.status(), 202, "waiting for approval");
    // Nobody can look at or decide a request without a web session.
    assert_eq!(
        api.call("GET", &format!("/api/v1/auth/device/{code}"), "", json!({}))
            .await
            .status(),
        401
    );
    assert_eq!(
        api.call(
            "POST",
            &format!("/api/v1/auth/device/{code}/approve"),
            "",
            json!({})
        )
        .await
        .status(),
        401
    );
    assert_eq!(
        collect(&device).await.status(),
        202,
        "an anonymous approve changes nothing"
    );
    // The approval page sees what it needs, also for a code typed in lower case without the dash.
    let typed = code.replace('-', "").to_lowercase();
    let info = body(
        api.call(
            "GET",
            &format!("/api/v1/auth/device/{typed}"),
            &admin_cookie,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(info["user_code"], code);
    assert_eq!(info["label"], "test-laptop");
    assert_eq!(info["status"], "pending");
    assert_eq!(info["signed_in_as"], admin_email);
    assert_eq!(
        api.call(
            "GET",
            "/api/v1/auth/device/AEIO-UAEI",
            &admin_cookie,
            json!({})
        )
        .await
        .status(),
        404
    );
    // Approve: the terminal collects its own working session, once.
    assert_eq!(
        body(
            api.call(
                "POST",
                &format!("/api/v1/auth/device/{code}/approve"),
                &admin_cookie,
                json!({})
            )
            .await
        )
        .await["status"],
        "approved"
    );
    let collected = collect(&device).await;
    assert_eq!(collected.status(), 200);
    assert!(
        collected.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("no-store")
    );
    let terminal_cookie = cookie(collected);
    let me = body(
        api.call("GET", "/api/v1/auth/me", &terminal_cookie, json!({}))
            .await,
    )
    .await;
    assert_eq!(me["user"]["email"], admin_email);
    assert_eq!(
        collect(&device).await.status(),
        410,
        "a request signs in once"
    );
    assert_eq!(
        api.call(
            "POST",
            &format!("/api/v1/auth/device/{code}/approve"),
            &admin_cookie,
            json!({})
        )
        .await
        .status(),
        404,
        "a used code cannot be approved again"
    );
    // Deny: the terminal is told, and gets no session.
    let second = body(api.call("POST", "/api/v1/auth/device", "", json!({})).await).await;
    let (device2, code2) = (
        second["device_code"].as_str().unwrap().to_owned(),
        second["user_code"].as_str().unwrap().to_owned(),
    );
    assert_ne!(code2, code);
    assert_eq!(
        api.call(
            "POST",
            &format!("/api/v1/auth/device/{code2}/deny"),
            &admin_cookie,
            json!({})
        )
        .await
        .status(),
        200
    );
    let denied = collect(&device2).await;
    assert_eq!(denied.status(), 403);
    assert!(denied.headers().get("set-cookie").is_none());
    // Wrong or malformed secrets are refused without a session.
    assert_eq!(collect(&"0".repeat(64)).await.status(), 404);
    assert_eq!(collect("short").await.status(), 400);
    // An expired request can be neither approved nor collected.
    let third = body(api.call("POST", "/api/v1/auth/device", "", json!({})).await).await;
    let (device3, code3) = (
        third["device_code"].as_str().unwrap().to_owned(),
        third["user_code"].as_str().unwrap().to_owned(),
    );
    sqlx::query("UPDATE tally_auth_device_codes SET expires_at = NOW() - INTERVAL '1 second' WHERE user_code = $1")
        .bind(&code3)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(collect(&device3).await.status(), 410);
    assert_eq!(
        api.call(
            "POST",
            &format!("/api/v1/auth/device/{code3}/approve"),
            &admin_cookie,
            json!({})
        )
        .await
        .status(),
        404
    );
    let expired = body(
        api.call(
            "GET",
            &format!("/api/v1/auth/device/{code3}"),
            &admin_cookie,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(expired["status"], "expired");
    // Every step is in the audit log, and no secret is.
    let audited: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE action LIKE 'auth.device.%' ORDER BY action",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    for action in [
        "auth.device.requested",
        "auth.device.approved",
        "auth.device.denied",
    ] {
        assert!(
            audited.iter().any(|a| a == action),
            "{action} in {audited:?}"
        );
    }
    let leaked: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE detail::text LIKE '%' || $1 || '%'",
    )
    .bind(&device)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(leaked, 0, "the secret device code is never audited");
    let stored: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM tally_auth_device_codes WHERE encode(device_hash, 'hex') = $1",
    )
    .bind(&device)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, 0, "only a hash of the secret is stored");
    // Waiting requests are capped, so the table cannot be filled from one address.
    let mut refused = None;
    for _ in 0..15 {
        let response = api.call("POST", "/api/v1/auth/device", "", json!({})).await;
        if response.status() == 429 {
            refused = Some(response.status());
            break;
        }
    }
    assert_eq!(refused, Some(reqwest::StatusCode::TOO_MANY_REQUESTS));
    sqlx::query("DELETE FROM tally_auth_device_codes")
        .execute(&pool)
        .await
        .unwrap();

    assert_eq!(
        api.call("POST", "/api/v1/auth/logout", &admin_cookie, json!({}))
            .await
            .status(),
        204
    );
    assert_eq!(
        api.call("GET", "/api/v1/tally/overview", &admin_cookie, json!({}))
            .await
            .status(),
        401
    );
    server.abort();
    smtp_task.abort();
    pool.close().await;
}
