use super::*;
use axum::{
    body::{Body, to_bytes},
    http::Request,
};
use tower::ServiceExt;

fn user() -> Value {
    json!({"schemas":[USER,ENTERPRISE],"userName":"alice@example.test","name":{"givenName":"Alice","familyName":"Example"},"displayName":"Alice Example","emails":[{"value":"alice@example.test","type":"work","primary":true}],"active":true,ENTERPRISE:{"department":"Engineering","organization":"Example"}})
}
fn patch(operations: Value) -> Value {
    let mut body = json!({"schemas":[PATCH]});
    body["Operations"] = operations;
    body
}
#[test]
fn enterprise_department_survives_put_and_scim_patch_forms() {
    let current = documents::normalize(&user(), "User").unwrap();
    assert_eq!(current[ENTERPRISE]["department"], "Engineering");
    for operations in [
        json!([{"op":"Replace","path":format!("{ENTERPRISE}:department"),"value":"Finance"}]),
        json!([{"op":"replace","value":{ENTERPRISE:{"department":"Finance"}}}]),
    ] {
        let next = documents::patch(&current, &patch(operations), "User").unwrap();
        assert_eq!(next[ENTERPRISE]["department"], "Finance");
        assert_eq!(next["userName"], "alice@example.test");
    }
    let next = documents::patch(
        &current,
        &patch(json!([{"op":"remove","path":format!("{ENTERPRISE}:department")}])),
        "User",
    )
    .unwrap();
    assert!(next[ENTERPRISE]["department"].is_null());
    let replaced = documents::normalize(
        &json!({"schemas":[USER],"userName":"alice@example.test"}),
        "User",
    )
    .unwrap();
    assert!(replaced[ENTERPRISE].is_null());
}
#[test]
fn provisioned_fields_cannot_create_login_credentials_or_roles() {
    let mut input = user();
    input["password"] = json!("not-stored");
    input["roles"] = json!([{"value":"admin"}]);
    input["id"] = json!("forged");
    input["meta"] = json!({"location":"evil"});
    let normalized = documents::normalize(&input, "User").unwrap();
    for key in ["password", "roles", "id", "meta"] {
        assert!(normalized.get(key).is_none());
    }
    assert!(
        documents::patch(
            &normalized,
            &patch(json!([{"op":"add","path":"roles","value":[{"value":"admin"}]}])),
            "User"
        )
        .is_err()
    );
}
#[test]
fn patch_handles_entra_active_and_filtered_email_without_partial_application() {
    let original = documents::normalize(&user(), "User").unwrap();
    let next=documents::patch(&original,&patch(json!([{"op":"Replace","path":"active","value":"False"},{"op":"replace","path":"emails[type eq \"work\"].value","value":"new@example.test"}])) ,"User").unwrap();
    assert_eq!(next["active"], false);
    assert_eq!(next["emails"][0]["value"], "new@example.test");
    assert!(documents::patch(&original,&patch(json!([{"op":"replace","path":"displayName","value":"changed"},{"op":"replace","path":"unsupported","value":"no"}])),"User").is_err());
    assert_eq!(original["displayName"], "Alice Example");
    assert!(documents::patch(&original,&patch(json!([{"op":"replace","path":"emails[type eq \"home\"].value","value":"missing@example.test"}])),"User").is_err());
}
#[test]
fn filters_unescape_values_and_reject_unsupported_expressions() {
    assert_eq!(
        eq_filter("UserName EQ \"Alice\\\"@example.test\"").unwrap(),
        ("username".into(), "Alice\"@example.test".into())
    );
    for value in [
        "userName co \"alice\"",
        "userName eq unquoted",
        "userName eq \"a\" or active eq true",
    ] {
        assert!(eq_filter(value).is_err());
    }
}
#[test]
fn group_patch_deduplicates_adds_and_removes_selected_members() {
    let a = Uuid::now_v7();
    let b = Uuid::now_v7();
    let current = documents::normalize(
        &json!({"schemas":[GROUP],"displayName":"Developers","members":[{"value":a}]}),
        "Group",
    )
    .unwrap();
    let next=documents::patch(&current,&patch(json!([{"op":"add","path":"members","value":[{"value":b},{"value":a}]},{"op":"remove","path":format!("members[value eq \"{a}\"]")}])) ,"Group").unwrap();
    assert_eq!(next["members"], json!([{"value":b,"type":"User"}]));
    assert!(documents::normalize(&json!({"schemas":[GROUP],"displayName":"Nested","members":[{"value":a,"type":"Group"}]}),"Group").is_err());
}
#[test]
fn malformed_attributes_and_unicode_paths_are_rejected_without_panics() {
    for path in [
        "🦀".repeat(80),
        "a".repeat(57) + "🦀",
        format!("{ENTERPRISE}:department.extra"),
        "name.givenName.extra".into(),
    ] {
        assert!(
            documents::patch(
                &user(),
                &patch(json!([{"op":"replace","path":path,"value":"bad"}])),
                "User"
            )
            .is_err()
        );
    }
    let mut value = user();
    value["active"] = json!(123);
    assert!(documents::normalize(&value, "User").is_err());
}
async fn request(
    app: Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/scim+json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .oneshot(
            request
                .body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1_000_000).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, value)
}
#[tokio::test]
#[ignore = "requires TALLY_DISPOSABLE_POSTGRES_URL pointing to a fresh database"]
#[allow(clippy::too_many_lines)] // One isolated directory lifecycle and its security boundaries.
async fn live_scim_provisions_profiles_without_auth_accounts_or_ai_activity() {
    let store = std::sync::Arc::new(
        tally_store_postgres::PostgresStore::connect(
            &std::env::var("TALLY_DISPOSABLE_POSTGRES_URL").unwrap(),
        )
        .await
        .unwrap(),
    );
    store.migrate().await.unwrap();
    let state = crate::state_from_store(
        store.clone(),
        tally_config::SecretCipher::from_bytes([7; 32]),
    )
    .await
    .unwrap();
    let installation = store
        .get_or_create_installation_identity()
        .await
        .unwrap()
        .installation_id;
    let admin = admin_routes(state.clone());
    let app = router(state);
    let (status, headers, _) =
        request(app.clone(), "GET", &format!("{BASE}/Users"), None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(headers[header::CONTENT_TYPE], "application/scim+json");
    let (status, headers, _) = request(app.clone(), "GET", "/unknown", None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_ne!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/scim+json")
    );
    let (status, _, issued) = request(
        admin.clone(),
        "POST",
        "/api/v1/tally/directory/connections",
        None,
        Some(json!({"name":"Test directory"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let token = issued["token"].as_str().unwrap();
    let connection = issued["id"].as_str().unwrap();
    let (status, _, config) = request(
        app.clone(),
        "GET",
        &format!("{BASE}/ServiceProviderConfig"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(config["patch"]["supported"], true);
    let (status, headers, created) = request(
        app.clone(),
        "POST",
        &format!("{BASE}/Users"),
        Some(token),
        Some(user()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(headers.contains_key(header::LOCATION));
    let id = created["id"].as_str().unwrap();
    let path = format!("{BASE}/Users/{id}");
    assert_eq!(created[ENTERPRISE]["department"], "Engineering");
    assert_eq!(
        request(
            app.clone(),
            "POST",
            &format!("{BASE}/Users"),
            Some(token),
            Some(user())
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let found = request(
        app.clone(),
        "GET",
        &format!("{BASE}/Users?filter=userName%20eq%20%22ALICE@example.test%22&count=0"),
        Some(token),
        None,
    )
    .await
    .2;
    assert_eq!(found["totalResults"], 1);
    assert_eq!(found["Resources"], json!([]));
    let mut identity = tally_core::IdentityObservation {
        subject_key: "source-alice".into(),
        email: Some("Alice@example.test".into()),
        source_subject: None,
        source_subject_kind: None,
        authority: None,
        directory_key: None,
        application_key: None,
        display_label: None,
    };
    assert_eq!(
        store
            .directory_profile(installation, Some(&identity))
            .await
            .unwrap()["profile"]["department"],
        "Engineering"
    );
    assert_eq!(
        store
            .directory_profile(Uuid::now_v7(), Some(&identity))
            .await
            .unwrap(),
        Value::Null
    );
    let group = json!({"schemas":[GROUP],"displayName":"Developers","members":[{"value":id}]});
    let (status, _, created_group) = request(
        app.clone(),
        "POST",
        &format!("{BASE}/Groups"),
        Some(token),
        Some(group),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let group_path = format!("{BASE}/Groups/{}", created_group["id"].as_str().unwrap());
    assert_eq!(
        store
            .directory_profile(installation, Some(&identity))
            .await
            .unwrap()["profile"]["groups"][0]["name"],
        "Developers"
    );
    let change = patch(
        json!([{"op":"replace","path":format!("{ENTERPRISE}:department"),"value":"Finance"}]),
    );
    assert_eq!(
        request(app.clone(), "PATCH", &path, Some(token), Some(change))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        store
            .directory_profile(installation, Some(&identity))
            .await
            .unwrap()["profile"]["department"],
        "Finance"
    );
    let invalid = patch(
        json!([{"op":"replace","path":format!("{ENTERPRISE}:department"),"value":"Wrong"},{"op":"add","path":"roles","value":[{"value":"admin"}]}]),
    );
    assert_eq!(
        request(app.clone(), "PATCH", &path, Some(token), Some(invalid))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(app.clone(), "GET", &path, Some(token), None)
            .await
            .2[ENTERPRISE]["department"],
        "Finance"
    );
    let (_, _, other) = request(
        admin.clone(),
        "POST",
        "/api/v1/tally/directory/connections",
        None,
        Some(json!({"name":"Other directory"})),
    )
    .await;
    let other_token = other["token"].as_str().unwrap();
    assert_eq!(
        request(app.clone(), "GET", &path, Some(other_token), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(
            app.clone(),
            "PATCH",
            &path,
            Some(other_token),
            Some(patch(
                json!([{"op":"replace","path":"active","value":false}])
            ))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(app.clone(), "DELETE", &path, Some(other_token), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(
            app.clone(),
            "POST",
            &format!("{BASE}/Groups"),
            Some(other_token),
            Some(
                json!({"schemas":[GROUP],"displayName":"Invalid members","members":[{"value":id}]})
            )
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let other_user = request(
        app.clone(),
        "POST",
        &format!("{BASE}/Users"),
        Some(other_token),
        Some(user()),
    )
    .await
    .2;
    assert_eq!(
        store
            .directory_profile(installation, Some(&identity))
            .await
            .unwrap()["status"],
        "ambiguous"
    );
    assert_eq!(
        request(
            app.clone(),
            "DELETE",
            &format!("{BASE}/Users/{}", other_user["id"].as_str().unwrap()),
            Some(other_token),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let active = patch(json!([{"op":"Replace","path":"active","value":"False"}]));
    assert_eq!(
        request(app.clone(), "PATCH", &path, Some(token), Some(active))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        store
            .directory_profile(installation, Some(&identity))
            .await
            .unwrap(),
        Value::Null
    );
    let mut renamed = user();
    renamed["userName"] = json!("new@example.test");
    renamed["emails"] = json!([{"value":"new@example.test"}]);
    assert_eq!(
        request(app.clone(), "PUT", &path, Some(token), Some(renamed))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        store
            .directory_profile(installation, Some(&identity))
            .await
            .unwrap(),
        Value::Null
    );
    identity.email = Some("new@example.test".into());
    assert_eq!(
        store
            .directory_profile(installation, Some(&identity))
            .await
            .unwrap()["status"],
        "matched"
    );
    let admin_path = format!("/api/v1/tally/directory/connections/{connection}");
    let rotated = request(
        admin.clone(),
        "POST",
        &format!("{admin_path}/token"),
        None,
        None,
    )
    .await
    .2;
    let replacement = rotated["token"].as_str().unwrap();
    assert_eq!(
        request(app.clone(), "GET", &path, Some(token), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(app.clone(), "DELETE", &path, Some(replacement), None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(app.clone(), "GET", &path, Some(replacement), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(app.clone(), "GET", &group_path, Some(replacement), None)
            .await
            .2["members"],
        json!([])
    );
    assert_eq!(
        request(app.clone(), "DELETE", &group_path, Some(replacement), None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let (_, _, new_user) = request(
        app.clone(),
        "POST",
        &format!("{BASE}/Users"),
        Some(replacement),
        Some(user()),
    )
    .await;
    assert_ne!(new_user["id"], id);
    assert_eq!(
        request(admin.clone(), "DELETE", &admin_path, None, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(
            app.clone(),
            "GET",
            &format!("{BASE}/Users"),
            Some(replacement),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    identity.email = Some("alice@example.test".into());
    assert_eq!(
        store
            .directory_profile(installation, Some(&identity))
            .await
            .unwrap(),
        Value::Null
    );
    let listed = request(
        admin,
        "GET",
        "/api/v1/tally/directory/connections",
        None,
        None,
    )
    .await
    .2
    .to_string();
    assert!(!listed.contains(token));
    assert!(!listed.contains(replacement));
    assert_eq!(store.list_governance_findings(10).await.unwrap(), []);
    let auth_table: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('tally_auth_users')::text")
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert!(auth_table.is_none());
    let audit: String =
        sqlx::query_scalar("SELECT coalesce(jsonb_agg(to_jsonb(a))::text,'') FROM audit_log a")
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert!(!audit.contains(token));
    assert!(!audit.contains(replacement));
}
