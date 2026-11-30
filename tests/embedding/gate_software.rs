//! Compiled in Gate's worker test crate; see docs/gate-embedding.md.
//! Exercises Gate's real router, RBAC, directory adapter and ordered migrations.
use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use chrono::{Duration, Utc};
use ggate_api::iam::auth::middleware::{AuthMethod, AuthUser, JwtAuth};
use serde_json::{Value, json};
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
        // Paged OAuth uses this same Gate-owned router, RBAC and PostgreSQL pool.
        let oauth_source = Uuid::new_v4();
        let run = Uuid::new_v4();
        let mut page = json!({"provider":"okta","tenant_id":"https://fixture.okta.com","observed_at":at,"run_id":run,"sequence":0,"previous_digest":null,"status":"running","completed_traversals":[],"pages":[{"scope_role":"tenant","page_number":0,"source_page_key":tally_core::snapshot_digest(&"gate-page-0").unwrap(),"previous_digest":null,"final_page":false,"collection":{"dataset":"application_registrations","scope_id":"tenant","status":"complete","examined":1,"records":[{"type":"application","app":{"id":"app1","client_id":"client1","protocol":"open_id_connect","name":"ChatGPT","publisher":null,"enabled":true,"domains":[]}}],"window_start":null,"window_end":null}}]});
        let input = |page: &Value, step| json!({"adapter":"okta_oauth","connector_instance_id":oauth_source,"checkpoint":format!("gate-page-{step}"),"data":page.to_string()});
        request(
            &app,
            "POST",
            "/api/v1/tally/imports/preview",
            input(&page, 0),
            Some(&["connectors:read"]),
            403,
        )
        .await;
        admit(&app, input(&page, 0)).await;
        let path = format!("/api/v1/tally/event-stream?connector_id={oauth_source}");
        let pending = request(
            &app,
            "GET",
            &path,
            Value::Null,
            Some(&["inventory:read"]),
            200,
        )
        .await;
        let records = pending["items"].as_array().unwrap();
        let application = records
            .iter()
            .find(|o| o["oauth"]["evidence"]["type"] == "application")
            .unwrap();
        let application_id = application["observation_id"].as_str().unwrap().to_owned();
        assert_eq!(
            pending["oauth_states"][&application_id]["state"],
            "collection_in_progress"
        );
        assert!(application["actor"]["identity"].is_null());
        page["previous_digest"] = records
            .iter()
            .find(|o| o["oauth"]["evidence"]["type"] == "collection_progress")
            .unwrap()["oauth"]["evidence"]["digest"]
            .clone();
        page["pages"][0]["previous_digest"] = records
            .iter()
            .find(|o| o["oauth"]["evidence"]["type"] == "snapshot_page")
            .unwrap()["oauth"]["evidence"]["digest"]
            .clone();
        page["sequence"] = json!(1);
        page["status"] = json!("complete");
        page["pages"][0]["page_number"] = json!(1);
        page["pages"][0]["source_page_key"] =
            json!(tally_core::snapshot_digest(&"gate-page-1").unwrap());
        page["pages"][0]["final_page"] = json!(true);
        page["pages"][0]["collection"]["examined"] = json!(0);
        page["pages"][0]["collection"]["records"] = json!([]);
        admit(&app, input(&page, 1)).await;
        admit(&app, input(&page, 1)).await;
        let current = request(
            &app,
            "GET",
            &path,
            Value::Null,
            Some(&["inventory:read"]),
            200,
        )
        .await;
        assert_eq!(
            current["oauth_states"][&application_id]["state"],
            "reported_present"
        );
        assert_eq!(current["oauth_states"][&application_id]["pages"], 2);
        assert_eq!(current["findings"], json!([]));
        let coverage = request(
            &app,
            "GET",
            "/api/v1/tally/connectors",
            Value::Null,
            Some(&["connectors:read"]),
            200,
        )
        .await;
        let runs = coverage["oauth_runs"].as_array().unwrap();
        let run = runs
            .iter()
            .find(|r| r["connector_instance_id"] == oauth_source.to_string())
            .unwrap();
        assert_eq!(run["status"], "complete");
        assert_eq!(run["pages"], 2);

        // TUI operations retain host connector permissions and the existing shared store.
        store.put_connector_job(&tally_store_postgres::ConnectorJobSpec {
            job_id: Uuid::new_v4(), connector_instance_id: oauth_source,
            mode: tally_store_postgres::ConnectorJobMode::Scheduled,
            status: tally_store_postgres::ConnectorJobStatus::Paused,
            schedule_seconds: Some(3600), next_run_at: None,
            config_refs: json!({"kind":"oauth_inventory_v1","provider":"okta"}),
            credentials: None, updated_at: Utc::now(),
        }).await.unwrap();
        let history_path = format!("/api/v1/tally/connectors/{oauth_source}/runs");
        request(&app,"GET",&history_path,json!({}),Some(&["inventory:read"]),403).await;
        let history = request(&app,"GET",&history_path,json!({}),Some(&["connectors:read"]),200).await;
        assert!(history["items"].as_array().unwrap().len() >= 2);
        let schedule_path = format!("/api/v1/tally/connectors/{oauth_source}/schedule-state");
        request(&app,"POST",&schedule_path,json!({"paused":false}),Some(&["connectors:read"]),403).await;
        let enabled = request(&app,"POST",&schedule_path,json!({"paused":false}),Some(&["connectors:write"]),200).await;
        assert_eq!(enabled["status"],"enabled");
        let paused = request(&app,"POST",&schedule_path,json!({"paused":true}),Some(&["connectors:write"]),200).await;
        assert_eq!(paused["status"],"paused");

        // New passive feeds use the host's same import permissions and neutral network findings.
        for (adapter,record) in [
            ("route53_resolver",json!({"version":"1.1","account_id":"123456789012","region":"us-east-1","resource_id":"rp-fixture","query_timestamp":at,"query_name":"api.openai.com","query_type":"A","query_class":"IN","rcode":"NOERROR","srcaddr":"10.95.0.1","srcport":45000,"transport":"UDP"})),
            ("generic_dns",json!({"timestamp":at,"producer":"resolver","event_id":"event-1","query":"api.openai.com","client_ip":"10.95.0.1"})),
            ("generic_proxy",json!({"timestamp":at,"producer":"proxy","event_id":"event-1","host":"api.openai.com","client_ip":"10.95.0.1"})),
        ] {
            let source=Uuid::new_v4();
            let mut input=json!({"adapter":adapter,"connector_instance_id":source,"checkpoint":"gate-passive","data":record.to_string()});
            request(&app,"POST","/api/v1/tally/imports/preview",input.clone(),Some(&["inventory:read"]),403).await;
            let preview=request(&app,"POST","/api/v1/tally/imports/preview",input.clone(),Some(&["connectors:write"]),200).await;
            input["confirm_canonical_digest"]=preview["canonical_digest"].clone();
            let receipt=request(&app,"POST","/api/v1/tally/imports",input,Some(&["connectors:write"]),200).await;
            assert_eq!(receipt["accepted"],1);
            let events=request(&app,"GET",&format!("/api/v1/tally/event-stream?connector_id={source}"),Value::Null,Some(&["inventory:read"]),200).await;
            assert_eq!(events["items"].as_array().unwrap().len(),1);
            assert_ne!(events["items"][0]["service"]["ai_request"],true);
            assert!(events["items"][0]["actor"]["identity"].is_null());
            let findings=request(&app,"GET","/api/v1/tally/findings",Value::Null,Some(&["inventory:read"]),200).await;
            let owned:Vec<_>=findings.as_object().unwrap().values().flat_map(|v|v.as_array().unwrap()).filter(|f|f["connectors"].as_array().unwrap().iter().any(|c|c["connector_instance_id"]==source.to_string())).collect();
            assert!(!owned.is_empty());assert!(owned.iter().all(|f|f["evidence_kind"]=="network_activity"));
        }

        request(&app,"GET","/api/v1/tally/connectors/capabilities",Value::Null,Some(&["inventory:read"]),403).await;
        let capabilities=request(&app,"GET","/api/v1/tally/connectors/capabilities",Value::Null,Some(&["connectors:read"]),200).await;
        for id in ["generic_saas_inventory","teams_inventory","github_inventory","aws_agentcore_inventory","vertex_agent_inventory"] {
            assert!(capabilities["register"]["catalog"].as_array().unwrap().iter().any(|entry|entry["catalog_id"]==id));
        }
        // Typed SaaS assignments use Gate's protected admission and inventory routes too.
        for provider in ["generic", "teams", "github", "aws_agent_core", "vertex_agent_engine"] {
        let source=Uuid::new_v4();
        let mut collection=json!({"provider":"generic","tenant_id":"gate-fixture","observed_at":at,"run_id":Uuid::new_v4(),"sequence":0,"previous_digest":null,"status":"complete","completed_traversals":[],"pages":[{"dataset":"seats","scope_kind":"tenant","scope_id":"tenant","page_number":0,"previous_digest":null,"source_page_key":"a".repeat(64),"final_page":true,"status":"complete","examined":1,"records":[{"type":"seat_assignment","id":"seat-1","app":{"id":"copilot","name":"GitHub Copilot","domains":[]},"subject":{"kind":"user","id":"user-1","email":"owner@example.test"},"status":"assigned"}]}]});
        if provider == "teams" {
            collection["provider"]=json!("teams");collection["tenant_id"]=json!("33333333-3333-4333-8333-333333333333");
            collection["pages"][0]["dataset"]=json!("applications");collection["pages"][0]["scope_kind"]=json!("user");collection["pages"][0]["scope_id"]=json!("44444444-4444-4444-8444-444444444444");
            collection["pages"][0]["records"]=json!([{"type":"application_installation","id":"installation-one","app":{"id":"chatgpt","name":"ChatGPT"},"subject":{"kind":"user","id":"44444444-4444-4444-8444-444444444444"},"status":"installed"}]);
        }
        if provider == "github" {
            collection["provider"]=json!("github");collection["tenant_id"]=json!("12345");
        }
        if provider == "aws_agent_core" {
            collection["provider"]=json!(provider);collection["tenant_id"]=json!("123456789012");
            collection["pages"][0]["dataset"]=json!("managed_agents");collection["pages"][0]["scope_id"]=json!("runtimes:us-east-1");
            collection["pages"][0]["records"]=json!([{"type":"managed_agent","id":"arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/Runtime_0-0123456789","name":"Runtime_0","app":{"id":"amazon_bedrock_agentcore","name":"Amazon Bedrock AgentCore","domains":[]},"kind":"agent_runtime","status":"configured"}]);
        }
        if provider == "vertex_agent_engine" {
            collection["provider"]=json!(provider);collection["tenant_id"]=json!("123456789012");
            collection["pages"][0]["dataset"]=json!("managed_agents");collection["pages"][0]["scope_id"]=json!("reasoning-engines:us-central1");
            collection["pages"][0]["records"]=json!([{"type":"managed_agent","id":"projects/123456789012/locations/us-central1/reasoningEngines/123456789","name":"Vertex runtime 0","app":{"id":"google_vertex_agent_engine","name":"Google Vertex AI Agent Engine","domains":[]},"kind":"agent_runtime","status":"configured"}]);
        }
        let adapter=match provider {"vertex_agent_engine"=>"vertex_agent_inventory","aws_agent_core"=>"aws_agentcore_inventory","teams"=>"teams_inventory","github"=>"github_inventory",_=>"generic_saas_inventory"};
        let mut input=json!({"adapter":adapter,"connector_instance_id":source,"checkpoint":"gate-saas","data":collection.to_string()});
        request(&app,"POST","/api/v1/tally/imports/preview",input.clone(),Some(&["inventory:read"]),403).await;
        let preview=request(&app,"POST","/api/v1/tally/imports/preview",input.clone(),Some(&["connectors:write"]),200).await;
        input["confirm_canonical_digest"]=preview["canonical_digest"].clone();
        let receipt=request(&app,"POST","/api/v1/tally/imports",input,Some(&["connectors:write"]),200).await;
        assert_eq!(receipt["findings_updated"],0);assert_eq!(receipt["saas_checkpoint"]["status"],"complete");
        let events=request(&app,"GET",&format!("/api/v1/tally/event-stream?connector_id={source}"),Value::Null,Some(&["inventory:read"]),200).await;
        let event=events["items"].as_array().unwrap().iter().find(|e|e["saas_inventory"]["evidence"]["type"]=="record").unwrap();
        assert!(event["actor"]["identity"].is_null());assert_ne!(event["service"]["ai_request"],true);assert!(events["findings"].as_array().unwrap().is_empty());assert_eq!(events["saas_inventory_states"][event["observation_id"].as_str().unwrap()]["state"],"reported_present");

        }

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
        assert!(
            store
                .software_coverage(Uuid::new_v4())
                .await
                .unwrap()
                .is_empty()
        );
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
