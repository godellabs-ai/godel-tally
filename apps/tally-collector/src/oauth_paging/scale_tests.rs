//! Enterprise-sized HTTP fixtures: production paging and real PostgreSQL admission/replay.
use super::*;
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, Uri},
    response::IntoResponse,
    routing::get,
};
use serde_json::json;

async fn fixture(provider: Provider) -> (String, tokio::task::JoinHandle<()>) {
    async fn handle(
        State((provider, origin)): State<(Provider, String)>,
        uri: Uri,
        headers: HeaderMap,
    ) -> axum::response::Response {
        assert_eq!(headers["authorization"], "Bearer fixture-token");
        let params: std::collections::BTreeMap<_, _> =
            url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
                .into_owned()
                .collect();
        let offset = params
            .get("after")
            .or_else(|| params.get("pageToken"))
            .map_or(0, |n| n.parse::<usize>().unwrap());
        let path = uri.path();
        if provider == Provider::GoogleWorkspace {
            if path == "/admin/directory/v1/users" {
                assert_eq!(params["maxResults"], "500");
                let end = (offset + 500).min(2001);
                let users:Vec<_>=(offset..end).map(|i|json!({"id":format!("user{i:04}"),"primaryEmail":format!("user{i:04}@example.test"),"customerId":"Ccustomer","privateNotes":"CENSUS-PRIVATE-CANARY"})).collect();
                let mut body = json!({"kind":"admin#directory#users","users":users});
                if end < 2001 {
                    body["nextPageToken"] = json!(end.to_string());
                }
                return Json(body).into_response();
            }
            if path.ends_with("/tokens") {
                let items: Vec<_> = if path.contains("/user0000/") {
                    (0..8101).map(|i|json!({"kind":"admin#directory#token","clientId":format!("client{i:05}.apps.googleusercontent.com"),"displayText":"ChatGPT","userKey":"user0000","scopes":["openid"],"access_token":"SECRET-CANARY"})).collect()
                } else {
                    vec![]
                };
                return Json(json!({"kind":"admin#directory#tokenList","items":items}))
                    .into_response();
            }
        } else if provider == Provider::Okta {
            let (rows, end, total) = if path == "/api/v1/apps" {
                let end = (offset + 20).min(501);
                ((offset..end).map(|i|json!({"id":format!("app{i:04}"),"label":"ChatGPT","signOnMode":"OPENID_CONNECT","status":"ACTIVE","credentials":{"oauthClient":{"client_id":format!("client{i:04}"),"client_secret":"SECRET-CANARY"}}})).collect::<Vec<_>>(),end,501)
            } else if path == "/api/v1/apps/app0000/grants" {
                assert!(
                    uri.query().is_none(),
                    "grant endpoint has no pagination parameters"
                );
                let end = 8101;
                ((offset..end).map(|i|json!({"id":format!("grant{i:05}"),"clientId":"client0000","issuer":"https://fixture.okta.com","scopeId":"openid","source":"END_USER","status":"ACTIVE","userId":format!("user{i:05}")})).collect(),end,8101)
            } else if path.ends_with("/grants") || path.ends_with("/tokens") {
                (vec![], 0, 0)
            } else {
                return StatusCode::NOT_FOUND.into_response();
            };
            let mut response = Json(rows).into_response();
            if end < total {
                response.headers_mut().insert(
                    "link",
                    format!("<{origin}{path}?limit=20&after={end}>; rel=\"next\"")
                        .parse()
                        .unwrap(),
                );
            }
            return response;
        }
        StatusCode::NOT_FOUND.into_response()
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let router = Router::new()
        .route("/{*path}", get(handle))
        .with_state((provider, origin.clone()));
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (origin, task)
}

#[tokio::test]
#[ignore = "requires disposable TALLY_OAUTH_PAGES_TEST_POSTGRES_URL"]
async fn google_enterprise_directory_and_large_principal_scope_are_paged() {
    let (origin, task) = fixture(Provider::GoogleWorkspace).await;
    let collection = testing::collect(
        &reqwest::Client::new(),
        &origin,
        "fixture-token",
        Provider::GoogleWorkspace,
        "Ccustomer",
        Utc::now() - Duration::minutes(1),
        false,
        86400,
        &[],
    )
    .await;
    let directory = collection
        .datasets
        .iter()
        .find(|d| d.dataset == Dataset::PrincipalTraversal)
        .unwrap();
    assert_eq!(directory.status, Status::Complete);
    assert_eq!(directory.examined, 2001);
    let grants = collection
        .datasets
        .iter()
        .filter(|d| d.dataset == Dataset::UserGrants && d.scope_id != "tenant")
        .collect::<Vec<_>>();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].records.len(), 8101);
    assert_eq!(grants[0].status, Status::Complete);
    let clients = collection
        .datasets
        .iter()
        .find(|d| d.dataset == Dataset::ClientApplications)
        .unwrap();
    assert_eq!(clients.records.len(), 8101);
    assert_eq!(clients.status, Status::Complete);
    let stored = serde_json::to_string(&collection).unwrap();
    assert!(
        !stored.contains("SECRET-CANARY")
            && !stored.contains("CENSUS-PRIVATE-CANARY")
            && !stored.contains("user2000")
    );
    task.abort();
}

#[tokio::test]
#[ignore = "requires disposable TALLY_OAUTH_PAGES_TEST_POSTGRES_URL"]
async fn okta_enterprise_application_list_and_large_grant_scope_are_paged() {
    let (origin, task) = fixture(Provider::Okta).await;
    let collection = testing::collect(
        &reqwest::Client::new(),
        &origin,
        "fixture-token",
        Provider::Okta,
        "https://fixture.okta.com",
        Utc::now() - Duration::minutes(1),
        false,
        86400,
        &[],
    )
    .await;
    let apps = collection
        .datasets
        .iter()
        .find(|d| d.dataset == Dataset::ApplicationRegistrations)
        .unwrap();
    assert_eq!(apps.records.len(), 501);
    assert_eq!(apps.status, Status::Complete);
    let grants = collection
        .datasets
        .iter()
        .find(|d| d.dataset == Dataset::ApplicationGrants && d.scope_id == "app0000")
        .unwrap();
    assert_eq!(grants.records.len(), 8101);
    assert_eq!(grants.status, Status::Complete);
    assert_eq!(
        collection
            .datasets
            .iter()
            .filter(|d| d.dataset == Dataset::RefreshTokens && d.status == Status::Complete)
            .count(),
        501
    );
    assert!(
        !serde_json::to_string(&collection)
            .unwrap()
            .contains("SECRET-CANARY")
    );
    task.abort();
}
