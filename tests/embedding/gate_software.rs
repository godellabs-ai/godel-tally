//! Compiled in Gate's worker test crate; see docs/gate-embedding.md.
//! Exercises Gate's real router, RBAC, directory adapter and ordered migrations.
use axum::{
    body::{to_bytes, Body},
    http::Request,
    Router,
};
use chrono::{Duration, Utc};
use ggate_api::iam::auth::middleware::{AuthMethod, AuthUser, JwtAuth};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::{str::FromStr, sync::Arc};
use uuid::Uuid;

async fn request(
    app: &Router,
    method: &str,
    path: &str,
    body: Value,
    permissions: Option<&[&str]>,
    expected: u16,
) -> Value {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    if let Some(permissions) = permissions {
        let permissions: Vec<String> = permissions.iter().map(|p| (*p).into()).collect();
        request.extensions_mut().insert(AuthUser {
            method: AuthMethod::Jwt(JwtAuth {
                user_id: Uuid::nil().to_string(),
                email: "operator@example.test".into(),
                session_id: "embedding-test".into(),
                role_id: "analyst".into(),
                permissions: permissions.clone(),
            }),
            role_id: "analyst".into(),
            permissions,
        });
    }
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = to_bytes(response.into_body(), 4_000_000).await.unwrap();
    assert_eq!(
        status,
        expected,
        "{method} {path}: {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}
use tower::ServiceExt;

fn snapshot(source: Uuid, at: chrono::DateTime<Utc>, status: &str, installed: bool) -> Value {
    let applications = if installed {
        json!([{"id":"cursor","name":"Cursor","version":"1.0","publisher":"Anysphere","bundle_id":null,"reported_at":null}])
    } else {
        json!([])
    };
    json!({"adapter":"intune_inventory","connector_instance_id":source,
        "checkpoint":format!("gate-software:{}",at.timestamp_millis()),
        "data":json!({"provider":"intune","tenant":"tenant-a","observed_at":at,
            "devices":[{"id":"managed-device","hostname":"mdm-laptop","os":"Windows","observed_at":null,
                "users":[{"id":"owner","email":"owner@example.test","label":"Managed owner","role":"associated_user"}],
                "software":{"status":status,"examined":applications.as_array().unwrap().len(),"applications":applications}}]}).to_string()})
}

async fn admit(app: &Router, mut input: Value) {
    let permissions = Some(&["connectors:write"][..]);
    let preview = request(
        app,
        "POST",
        "/api/v1/tally/imports/preview",
        input.clone(),
        permissions,
        200,
    )
    .await;
    input["confirm_canonical_digest"] = preview["canonical_digest"].clone();
    let receipt = request(
        app,
        "POST",
        "/api/v1/tally/imports",
        input,
        permissions,
        200,
    )
    .await;
    assert_eq!(receipt["findings_updated"], 0, "installation is not usage");
    assert_eq!(receipt["content_retained"], false);
}

#[tokio::test]
#[ignore = "requires GGATE_MIGRATION_TEST_POSTGRES; creates and drops an isolated schema"]
async fn gate_software_import_preserves_host_permissions_directory_and_lifecycle() {
    let url = std::env::var("GGATE_MIGRATION_TEST_POSTGRES").unwrap();
    let admin = sqlx::PgPool::connect(&url).await.unwrap();
    let schema = format!("gate_software_test_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    let options = PgConnectOptions::from_str(&url)
        .unwrap()
        .options([("search_path", schema.as_str())]);
    let pool = PgPoolOptions::new().connect_with(options).await.unwrap();
    let test_pool = pool.clone();
    let result = tokio::spawn(async move {
        let pool = test_pool;
        let store = Arc::new(ggate_tally_identity::store(pool.clone()));
        store.migrate().await.unwrap();
        ggate_worker::migrate::run(&pool, "tenant-a").await.unwrap();
        // Startup can repeat both migration runners against the same pool.
        store.migrate().await.unwrap();
        ggate_worker::migrate::run(&pool, "tenant-a").await.unwrap();
        let installation = store
            .get_or_create_installation_identity()
            .await
            .unwrap()
            .installation_id;
        let owner = Uuid::new_v4();
        sqlx::query("INSERT INTO endpoint_identities(id,user_name,email,display_name,department) VALUES($1,'owner@example.test','owner@example.test','Directory Owner','Engineering')")
            .bind(owner).execute(&pool).await.unwrap();
        let login_count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
            .fetch_one(&pool)
            .await
            .unwrap();
        let tally = tally_api::state_from_store(
            store.clone(),
            tally_config::SecretCipher::from_host_secret(b"gate-embedding-fixture"),
        )
        .await
        .unwrap();
        let state = Arc::new(ggate_api::state::AppState {
            global: Arc::new(ggate_api::state::GlobalRuntime {
                evaluator: ggate_api::eval::Evaluator::new(),
                started_at: std::time::Instant::now(),
                artifacts: None,
                scanner: None,
                embeddings: None,
            }),
            tenant: Arc::new(ggate_api::state::TenantRuntime {
                mcp_policy: Default::default(),
                ai_governance_policy: Default::default(),
                name: ggate_tenancy::TenantName::parse("tenant-a").unwrap(),
                store: Arc::new(ggate_api::store::InMemoryStore::new()),
                config: None,
                jwt_secret: Arc::from("gate-embedding-fixture-secret"),
                pg: pool.clone(),
                tally: Some(tally),
            }),
        });
        // Gate's outer authentication establishes AuthUser. Inject that typed boundary here;
        // real Gate RBAC still protects each embedded handler. This is not an SSO login test.
        let app = ggate_api::protected_router(state);
        let registry = request(
            &app,
            "GET",
            "/api/v1/tally/registry/mcp",
            Value::Null,
            Some(&["ai_registry:read"]),
            200,
        )
        .await;
        assert!(
            registry["items"].is_array(),
            "Gate retains its own MCP registry contract"
        );
        request(
            &app,
            "POST",
            "/api/v1/tally/registry/mcp/sanctions",
            json!({"server_keys":["mcp.context7"],"sanctioned":true}),
            Some(&["ai_registry:write"]),
            404,
        )
        .await;
        let source = Uuid::new_v4();
        let at = Utc::now() - Duration::hours(1);
        let input = snapshot(source, at, "complete", true);
        request(
            &app,
            "POST",
            "/api/v1/tally/imports/preview",
            input.clone(),
            None,
            401,
        )
        .await;
        request(
            &app,
            "POST",
            "/api/v1/tally/imports/preview",
            input.clone(),
            Some(&["connectors:read"]),
            403,
        )
        .await;
        admit(&app, input.clone()).await;
        admit(&app, input).await;
        let coverage = request(
            &app,
            "GET",
            "/api/v1/tally/connectors",
            Value::Null,
            Some(&["connectors:read"]),
            200,
        )
        .await;
        assert_eq!(coverage["software_coverage"][0]["devices"], 1);
        assert_eq!(coverage["software_coverage"][0]["complete"], 1);
        request(
            &app,
            "GET",
            "/api/v1/tally/connectors",
            Value::Null,
            Some(&["inventory:read"]),
            403,
        )
        .await;
        let events = request(
            &app,
            "GET",
            "/api/v1/tally/event-stream?kind=software_inventory&include_identity=true",
            Value::Null,
            Some(&["inventory:read"]),
            200,
        )
        .await;
        assert_eq!(
            events["items"].as_array().unwrap().len(),
            1,
            "replay must not duplicate evidence"
        );
        let event: tally_core::Observation =
            serde_json::from_value(events["items"][0].clone()).unwrap();
        let event_id = event.observation_id.to_string();
        assert!(event.actor.identity.is_none());
        assert_eq!(
            events["software_states"][&event_id]["state"],
            "reported_installed"
        );
        let identity = &events["identities"][&event_id];
        assert_eq!(identity["request_actor_inferred"], false);
        assert!(identity["device"]["device_id"].is_string());
        let owners = identity["related_users"].as_array().unwrap();
        assert!(
            owners.iter().any(|owner| owner["role"] == "associated_user"
                && owner["directory"]["profile"]["department"] == "Engineering"),
            "{identity}"
        );
        assert_eq!(events["findings"], json!([]));
        let queue = request(
            &app,
            "GET",
            "/api/v1/tally/event-stream?kind=software_inventory&status=authorization_queue",
            Value::Null,
            Some(&["inventory:read"]),
            200,
        )
        .await;
        assert_eq!(queue["total"], 0);
        admit(
            &app,
            snapshot(source, at + Duration::minutes(10), "access_denied", false),
        )
        .await;
        let context = store.software_context(&event, Utc::now()).await.unwrap();
        assert_eq!(context.state, "reported_installed");
        assert_eq!(context.collection_status, "access_denied");
        admit(
            &app,
            snapshot(source, at + Duration::minutes(20), "complete", false),
        )
        .await;
        assert_eq!(
            store
                .software_context(&event, Utc::now())
                .await
                .unwrap()
                .state,
            "no_longer_reported"
        );
        // Gate's own directory and login tables survive both software admission and retirement.
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users")
                .fetch_one(&pool)
                .await
                .unwrap(),
            login_count
        );
        assert_eq!(
            sqlx::query_scalar::<_, String>(
                "SELECT department FROM endpoint_identities WHERE id=$1"
            )
            .bind(owner)
            .fetch_one(&pool)
            .await
            .unwrap(),
            "Engineering"
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM tally_directory_connections")
                .fetch_one(&pool)
                .await
                .unwrap(),
            0
        );
        assert!(store
            .software_coverage(Uuid::new_v4())
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            store.software_coverage(installation).await.unwrap().len(),
            1
        );
    });
    // A spawned task reports assertion panics without skipping isolated-schema cleanup.
    let result = result.await;
    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
    result.unwrap();
}
