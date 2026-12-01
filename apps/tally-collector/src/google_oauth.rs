//! Google Workspace OAuth grants. Directory traversal is transient; only AI candidates persist.
use crate::{JobCredentials, PreparedJob};
use anyhow::{Context, Result, ensure};
#[cfg(test)]
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::BTreeSet;
use tally_connectors::oauth::{
    self, SourceApplication, SourceGrant, SourcePrincipal, SourceRecord,
};
#[cfg(test)]
use tally_connectors::{PseudonymizationKey, VendorImportConfig, oauth::Collection};
#[cfg(test)]
use tally_core::{OAuthDataset as Dataset, SnapshotCollectionStatus as Status};
use tally_core::{OAuthPrincipalKind, OAuthProvider};
use tally_store_postgres::{LeasedConnectorJob, PostgresStore};

pub(super) const SCOPES: &[&str] = &[
    "https://www.googleapis.com/auth/admin.directory.user.readonly",
    "https://www.googleapis.com/auth/admin.directory.user.security",
];

pub(crate) async fn prepare(
    store: &PostgresStore,
    credentials: &JobCredentials,
    client: &reqwest::Client,
    job: &LeasedConnectorJob,
) -> Result<PreparedJob, &'static str> {
    prepare_inner(store, credentials, client, job)
        .await
        .map_err(|error| crate::pull_failure::code(&error, "google_oauth_collection_failed"))
}

async fn prepare_inner(
    store: &PostgresStore,
    credentials: &JobCredentials,
    client: &reqwest::Client,
    job: &LeasedConnectorJob,
) -> Result<PreparedJob> {
    let provider = OAuthProvider::GoogleWorkspace;
    ensure!(
        job.connector_type == oauth::connector_type(provider),
        "Google OAuth provider mismatch"
    );
    let customer = credentials
        .require("customer_id")
        .map_err(anyhow::Error::msg)?;
    let subject = credentials
        .require("admin_email")
        .map_err(anyhow::Error::msg)?;
    let service_account = credentials
        .require("service_account_json")
        .map_err(anyhow::Error::msg)?;
    ensure!(
        oauth::valid_google_configuration(customer, subject, service_account),
        "Invalid Google OAuth configuration"
    );
    crate::oauth_paging::prepare(store, credentials, client, job, provider, customer).await
}

pub(super) async fn get(
    client: &reqwest::Client,
    url: reqwest::Url,
    token: &str,
    budget: &mut usize,
    bytes: &mut usize,
) -> Result<Value> {
    for attempt in 0..3 {
        ensure!(*budget > 0, "Google OAuth request budget");
        *budget -= 1;
        let response = client.get(url.clone()).bearer_auth(token).send().await?;
        if (response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
            || response.status().is_server_error())
            && attempt < 2
        {
            let delay = response
                .headers()
                .get("retry-after")
                .and_then(|h| h.to_str().ok())
                .and_then(|h| h.parse::<u64>().ok())
                .unwrap_or(1 << attempt)
                .clamp(1, 30);
            tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
            continue;
        }
        if response.status() == reqwest::StatusCode::FORBIDDEN {
            let error = response.error_for_status_ref().expect_err("403 response");
            let body = error_response(response).await?;
            *bytes += body.len();
            ensure!(
                *bytes <= tally_connectors::MAX_IMPORT_BYTES,
                "Google OAuth byte budget"
            );
            let quota = serde_json::from_slice::<Value>(&body).is_ok_and(|v| {
                v["error"]["errors"].as_array().is_some_and(|errors| {
                    errors.iter().any(|e| {
                        matches!(
                            e["reason"].as_str(),
                            Some("userRateLimitExceeded" | "quotaExceeded" | "rateLimitExceeded")
                        )
                    })
                })
            });
            if quota {
                if attempt < 2 {
                    tokio::time::sleep(std::time::Duration::from_secs(1 << attempt)).await;
                    continue;
                }
                anyhow::bail!("Google OAuth quota retry budget exhausted");
            }
            return Err(error.into());
        }
        let body = crate::pull_support::bounded_response(
            response.error_for_status()?,
            "Google OAuth dataset",
        )
        .await?;
        *bytes += body.len();
        ensure!(
            *bytes <= tally_connectors::MAX_IMPORT_BYTES,
            "Google OAuth byte budget"
        );
        return Ok(serde_json::from_slice(&body)?);
    }
    anyhow::bail!("Google OAuth retry budget")
}

async fn error_response(mut response: reqwest::Response) -> Result<Vec<u8>> {
    ensure!(
        response
            .content_length()
            .is_none_or(|length| length <= 65536),
        "Google error response size"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            body.len().saturating_add(chunk.len()) <= 65536,
            "Google error response size"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub(super) fn native_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub(super) async fn grants(
    client: &reqwest::Client,
    origin: &str,
    token: &str,
    user: &str,
    email: &str,
    budget: &mut usize,
) -> Result<(Vec<SourceRecord>, u32)> {
    ensure!(native_id(user), "Google user ID path");
    let url =
        reqwest::Url::parse(origin)?.join(&format!("/admin/directory/v1/users/{user}/tokens"))?;
    let value = get(client, url, token, budget, &mut 0).await?;
    ensure!(
        value["kind"] == "admin#directory#tokenList",
        "Google token-list envelope"
    );
    let mut records = Vec::new();
    let mut clients = BTreeSet::new();
    let mut examined = 0_u32;
    if let Some(rows) = value.get("items") {
        for row in rows.as_array().context("Google token-list rows")? {
            examined += 1;
            ensure!(
                examined <= 100_000
                    && row["userKey"] == user
                    && row["kind"] == "admin#directory#token",
                "Google token identity/scope mismatch"
            );
            let client_id = crate::oauth::text(row, "clientId", 512)?;
            ensure!(
                clients.insert(client_id.clone()),
                "Google duplicate client grants"
            );
            let app = SourceApplication {
                id: client_id.clone(),
                client_id: Some(client_id.clone()),
                protocol: Some(tally_core::ApplicationProtocol::OAuth2),
                name: crate::oauth::text(row, "displayText", 256)?,
                publisher: None,
                enabled: None,
                domains: vec![],
            };
            if oauth::identify(&app).is_none() {
                continue;
            }
            let permissions: Vec<String> = row["scopes"]
                .as_array()
                .context("Google grant scopes")?
                .iter()
                .map(|s| s.as_str().map(str::to_owned).context("Google grant scope"))
                .collect::<Result<_>>()?;
            records.push(SourceRecord::Grant {
                app,
                grant: SourceGrant {
                    id: client_id,
                    principal: SourcePrincipal {
                        kind: OAuthPrincipalKind::User,
                        id: user.into(),
                        email: Some(email.into()),
                    },
                    resource_id: None,
                    permissions,
                    revoked_at: None,
                    reported_status: None,
                },
            });
        }
    }
    Ok((records, examined))
}

#[cfg(test)]
async fn collect(
    client: &reqwest::Client,
    origin: &str,
    token: &str,
    customer: &str,
    now: DateTime<Utc>,
    known: &[String],
) -> Collection {
    crate::oauth_paging::testing::collect(
        client,
        origin,
        token,
        OAuthProvider::GoogleWorkspace,
        customer,
        now,
        false,
        86400,
        known,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        extract::State,
        http::{HeaderMap, Method, StatusCode, Uri},
        response::IntoResponse,
        routing::get,
    };
    use serde_json::json;
    use tally_core::OAuthEvidence;
    use uuid::Uuid;

    async fn fixture(mode: &'static str) -> (String, tokio::task::JoinHandle<()>) {
        async fn handle(
            State(mode): State<&'static str>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
        ) -> axum::response::Response {
            assert_eq!(method, Method::GET);
            assert_eq!(
                headers.get("authorization").unwrap(),
                "Bearer fixture-token"
            );
            let path = uri.path();
            if path == "/admin/directory/v1/users" {
                assert!(uri.query().unwrap().contains("customer=Ccustomer"));
                if mode == "directory-denied" {
                    return StatusCode::FORBIDDEN.into_response();
                }
                if mode == "directory-failure" && uri.query().unwrap().contains("pageToken") {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                if mode == "empty" {
                    return Json(json!({"kind":"admin#directory#users"})).into_response();
                }
                let second = uri.query().unwrap().contains("pageToken");
                let user = if second { "user2" } else { "user1" };
                let customer = if mode == "foreign" {
                    "Cforeign"
                } else {
                    "Ccustomer"
                };
                let mut page = json!({"kind":"admin#directory#users","users":[{"id":user,"primaryEmail":format!("{user}@example.test"),"customerId":customer,"privateNotes":"USER-PRIVATE-CANARY"}]});
                if !second || mode == "cycle" {
                    page["nextPageToken"] = json!("page2");
                }
                return Json(page).into_response();
            }
            let user = if path.ends_with("/user1/tokens") {
                "user1"
            } else if path.ends_with("/user2/tokens") {
                "user2"
            } else {
                panic!("unexpected endpoint {path}")
            };
            if user == "user2" && mode == "denied" {
                return StatusCode::FORBIDDEN.into_response();
            }
            if user == "user2" && mode == "quota" {
                return (StatusCode::FORBIDDEN,Json(json!({"error":{"errors":[{"reason":"userRateLimitExceeded","message":"PRIVATE-CANARY"}]}}))).into_response();
            }
            if user == "user2" && mode == "malformed" {
                return Json(json!({"kind":"admin#directory#tokenList","items":null}))
                    .into_response();
            }
            if mode == "no-grants" {
                return Json(json!({"kind":"admin#directory#tokenList"})).into_response();
            }
            let name = if user == "user2" && mode == "name-conflict" {
                "Claude"
            } else {
                "ChatGPT"
            };
            let subject = if mode == "wrong-subject" {
                "other-user"
            } else {
                user
            };
            Json(json!({"kind":"admin#directory#tokenList","items":[
                {"kind":"admin#directory#token","clientId":"client.apps.googleusercontent.com","displayText":name,"userKey":subject,"scopes":["https://www.googleapis.com/auth/drive.readonly"],"nativeApp":true,"access_token":"SECRET-CANARY"},
                {"kind":"admin#directory#token","clientId":"unrelated-client","displayText":"UNRELATED-CANARY","userKey":subject,"scopes":["email"]}
            ]})).into_response()
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new()
                    .route("/{*path}", get(handle))
                    .with_state(mode),
            )
            .await
            .unwrap();
        });
        (origin, task)
    }
    fn normalize(collection: &Collection) -> tally_connectors::VendorImportOutcome {
        oauth::import_json(
            &serde_json::to_vec(&oauth::PagedCollection::single(collection.clone())).unwrap(),
            OAuthProvider::GoogleWorkspace,
            &VendorImportConfig {
                installation_id: Uuid::from_u128(1),
                connector_instance_id: Uuid::from_u128(2),
                implementation_version: "fixture".into(),
                source_lineage_id: None,
                received_at: collection.observed_at,
                checkpoint: tally_connectors::Cursor("fixture".into()),
                pseudonymization_key: PseudonymizationKey::new(&[9; 32]).unwrap(),
            },
        )
        .unwrap()
    }
    async fn collection(mode: &'static str) -> Collection {
        let (origin, task) = fixture(mode).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let result = collect(
            &client,
            &origin,
            "fixture-token",
            "Ccustomer",
            Utc::now(),
            &["deleted-user".into(), "user2".into()],
        )
        .await;
        task.abort();
        result
    }
    #[tokio::test]
    #[ignore = "requires disposable TALLY_OAUTH_PAGES_TEST_POSTGRES_URL"]
    async fn google_http_pages_project_grants_and_aggregate_clients_without_tokens_or_usage() {
        let result = collection("complete").await;
        let apps = result
            .datasets
            .iter()
            .find(|d| d.dataset == Dataset::ClientApplications)
            .unwrap();
        assert_eq!(apps.status, Status::Complete);
        assert_eq!(apps.records.len(), 1);
        assert_eq!(apps.examined, 1);
        let removed = result
            .datasets
            .iter()
            .find(|d| d.scope_id == "deleted-user")
            .unwrap();
        assert_eq!(removed.status, Status::Complete);
        assert!(removed.records.is_empty());
        let normalized = normalize(&result);
        assert_eq!(
            normalized
                .batch
                .observations
                .iter()
                .filter(|o| matches!(o.oauth.as_ref().unwrap().evidence, OAuthEvidence::Grant(_)))
                .count(),
            2
        );
        assert!(
            normalized
                .batch
                .observations
                .iter()
                .all(|o| !o.service.ai_request
                    && o.actor.identity.is_none()
                    && o.agent.key.is_none()
                    && o.oauth.as_ref().unwrap().valid_for(o))
        );
        let retained = serde_json::to_string(&normalized.batch).unwrap();
        for forbidden in [
            "SECRET-CANARY",
            "USER-PRIVATE-CANARY",
            "UNRELATED-CANARY",
            "nativeApp",
            "access_token",
        ] {
            assert!(!retained.contains(forbidden));
        }
    }
    #[tokio::test]
    #[ignore = "requires disposable TALLY_OAUTH_PAGES_TEST_POSTGRES_URL"]
    async fn google_failed_users_preserve_independent_grants_and_incomplete_client_coverage() {
        for mode in ["denied", "quota", "malformed", "name-conflict"] {
            let result = collection(mode).await;
            let apps = result
                .datasets
                .iter()
                .find(|d| d.dataset == Dataset::ClientApplications)
                .unwrap();
            assert_eq!(apps.status, Status::Incomplete);
            assert!(apps.records.is_empty());
            let first = result
                .datasets
                .iter()
                .find(|d| d.scope_id == "user1")
                .unwrap();
            assert_eq!(first.status, Status::Complete);
            assert_eq!(first.records.len(), 1);
            if mode == "denied" {
                assert_eq!(
                    result
                        .datasets
                        .iter()
                        .find(|d| d.scope_id == "user2")
                        .unwrap()
                        .status,
                    Status::AccessDenied
                );
            }
            if mode == "quota" {
                assert_eq!(
                    result
                        .datasets
                        .iter()
                        .find(|d| d.scope_id == "user2")
                        .unwrap()
                        .status,
                    Status::Incomplete
                );
            }
            normalize(&result);
        }
    }
    #[tokio::test]
    #[ignore = "requires disposable TALLY_OAUTH_PAGES_TEST_POSTGRES_URL"]
    async fn google_failed_directory_scope_and_cycles_never_retire_prior_users() {
        for mode in [
            "foreign",
            "cycle",
            "directory-failure",
            "directory-denied",
            "wrong-subject",
        ] {
            let result = collection(mode).await;
            assert!(
                result
                    .datasets
                    .iter()
                    .filter(|d| d.dataset == Dataset::ClientApplications)
                    .all(|d| d.status != Status::Complete && d.records.is_empty())
            );
            if mode != "wrong-subject" {
                assert!(
                    result
                        .datasets
                        .iter()
                        .filter(|d| d.scope_id == "deleted-user")
                        .all(|d| d.status == Status::NotCollected && d.records.is_empty())
                );
            }
            normalize(&result);
        }
        for mode in ["empty", "no-grants"] {
            let result = collection(mode).await;
            normalize(&result);
            assert!(result.datasets.iter().all(|d| d.records.is_empty()));
            assert_eq!(
                result
                    .datasets
                    .iter()
                    .find(|d| d.scope_id == "deleted-user")
                    .unwrap()
                    .status,
                Status::Complete
            );
        }
    }
    #[tokio::test]
    #[ignore = "requires disposable native HTTPS TALLY_OAUTH_E2E_API_URL, TALLY_GOOGLE_E2E_SOURCE and TALLY_SECRET_KEY"]
    async fn google_oauth_http_collection_to_authenticated_native_api() {
        let api = reqwest::Url::parse(&std::env::var("TALLY_OAUTH_E2E_API_URL").unwrap()).unwrap();
        assert_eq!(api.scheme(), "https");
        assert_eq!(api.host_str(), Some("127.0.0.1"));
        let source =
            uuid::Uuid::parse_str(&std::env::var("TALLY_GOOGLE_E2E_SOURCE").unwrap()).unwrap();
        let import_token = tally_config::SecretCipher::from_env()
            .unwrap()
            .collector_import_token();
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let at = Utc::now() - chrono::Duration::minutes(1);
        let (origin, task) = fixture("complete").await;
        let collection = collect(&client, &origin, "fixture-token", "Ccustomer", at, &[]).await;
        task.abort();
        normalize(&collection);
        let data =
            serde_json::to_string(&oauth::PagedCollection::single(collection.clone())).unwrap();
        assert!(!data.contains("CANARY"));
        let request = json!({"adapter":"google_workspace_oauth","connector_instance_id":source,"friendly_name":"Workspace OAuth · synthetic preview","checkpoint":format!("oauth:{}",at.timestamp_millis()),"data":data});
        let preview: Value = client
            .post(api.join("/api/v1/tally/imports/preview").unwrap())
            .header("x-tally-collector-token", &import_token)
            .json(&request)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let mut commit = request.clone();
        commit["confirm_canonical_digest"] = preview["canonical_digest"].clone();
        let receipt: Value = client
            .post(api.join("/api/v1/tally/imports").unwrap())
            .header("x-tally-collector-token", &import_token)
            .json(&commit)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(receipt["findings_updated"], 0);
        assert_eq!(receipt["content_retained"], false);
    }
}
