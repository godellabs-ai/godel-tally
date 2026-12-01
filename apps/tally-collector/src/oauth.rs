//! Read-only Entra acquisition, with independent, fail-closed dataset completeness.
use crate::{JobCredentials, PreparedJob};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use std::collections::BTreeMap;
use tally_connectors::oauth::{
    self, CollectedDataset, SourceApplication, SourceGrant, SourcePrincipal, SourceRecord,
    SourceSignIn,
};
#[cfg(test)]
use tally_connectors::{PseudonymizationKey, VendorImportConfig, oauth::Collection};
use tally_core::{
    OAuthDataset as Dataset, OAuthPrincipalKind as Principal, OAuthProvider,
    SnapshotCollectionStatus as Status,
};
use tally_store_postgres::{LeasedConnectorJob, PostgresStore};

pub(crate) async fn prepare(
    store: &PostgresStore,
    credentials: &JobCredentials,
    client: &reqwest::Client,
    job: &LeasedConnectorJob,
) -> Result<PreparedJob, &'static str> {
    prepare_inner(store, credentials, client, job)
        .await
        .map_err(|error| crate::pull_failure::code(&error, "oauth_collection_failed"))
}
async fn prepare_inner(
    store: &PostgresStore,
    credentials: &JobCredentials,
    client: &reqwest::Client,
    job: &LeasedConnectorJob,
) -> Result<PreparedJob> {
    ensure!(
        job.connector_type == oauth::connector_type(OAuthProvider::Entra),
        "OAuth provider mismatch"
    );
    let tenant = credentials
        .require("tenant_id")
        .map_err(|_| anyhow::anyhow!("OAuth tenant missing"))?;
    crate::oauth_paging::prepare(
        store,
        credentials,
        client,
        job,
        OAuthProvider::Entra,
        tenant,
    )
    .await
}
pub(super) fn failure(error: &anyhow::Error) -> Status {
    match error
        .downcast_ref::<reqwest::Error>()
        .and_then(reqwest::Error::status)
    {
        Some(reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN) => {
            Status::AccessDenied
        }
        Some(reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::NOT_IMPLEMENTED) => {
            Status::Unsupported
        }
        _ => Status::Incomplete,
    }
}
pub(super) fn dataset(
    dataset: Dataset,
    scope_id: &str,
    status: Status,
    now: DateTime<Utc>,
    window: i64,
) -> CollectedDataset {
    CollectedDataset {
        dataset,
        scope_id: scope_id.into(),
        status,
        examined: 0,
        records: vec![],
        window_start: dataset
            .is_authentication()
            .then_some(now - Duration::seconds(window)),
        window_end: dataset.is_authentication().then_some(now),
    }
}
pub(super) fn text(row: &Value, key: &str, max: usize) -> Result<String> {
    let value = row[key]
        .as_str()
        .context("OAuth required metadata missing")?;
    ensure!(
        !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control),
        "OAuth invalid metadata"
    );
    Ok(value.into())
}
fn optional(row: &Value, key: &str, max: usize) -> Result<Option<String>> {
    if row.get(key).is_none_or(Value::is_null) {
        Ok(None)
    } else {
        text(row, key, max).map(Some)
    }
}
fn uuid(row: &Value, key: &str) -> Result<String> {
    let value = uuid::Uuid::parse_str(&text(row, key, 36)?)?;
    ensure!(!value.is_nil(), "OAuth empty UUID");
    Ok(value.to_string())
}
pub(super) fn app(row: &Value) -> Result<SourceApplication> {
    let mut domains = Vec::new();
    for value in [
        row.get("publisherDomain"),
        row.get("homepage"),
        row.get("web").and_then(|v| v.get("homePageUrl")),
    ]
    .into_iter()
    .flatten()
    .filter_map(Value::as_str)
    {
        if value.len() > 2048 {
            continue;
        }
        let host = if value.contains("://") {
            reqwest::Url::parse(value)
                .ok()
                .filter(|u| matches!(u.scheme(), "http" | "https"))
                .and_then(|u| u.host_str().map(str::to_owned))
        } else {
            Some(value.to_owned())
        };
        if let Some(host) = host.and_then(|host| {
            tally_core::Hostname::parse(&host)
                .ok()
                .map(|h| h.as_str().to_owned())
        }) {
            domains.push(host);
        }
    }
    domains.sort();
    domains.dedup();
    Ok(SourceApplication {
        id: uuid(row, "id")?,
        client_id: Some(uuid(row, "appId")?),
        protocol: None,
        name: text(row, "displayName", 256)?,
        publisher: optional(row, "publisherName", 256)?.or(optional(row, "publisherDomain", 256)?),
        enabled: row
            .get("accountEnabled")
            .filter(|v| !v.is_null())
            .map(|v| v.as_bool().context("OAuth invalid enabled state"))
            .transpose()?,
        domains,
    })
}
pub(super) fn project_grants(
    rows: &[Value],
    app: &SourceApplication,
    kind: Dataset,
    tenant: &str,
    roles: &BTreeMap<(String, String), String>,
) -> Result<Vec<SourceRecord>> {
    rows.iter()
        .map(|row| -> Result<_> {
            let resource = uuid(row, "resourceId")?;
            let (principal, permissions) = if kind == Dataset::DelegatedGrants {
                ensure!(
                    uuid(row, "clientId")? == app.id,
                    "OAuth grant client mismatch"
                );
                let principal = match row["consentType"].as_str() {
                    Some("AllPrincipals") => {
                        ensure!(
                            row.get("principalId").is_none_or(Value::is_null),
                            "OAuth tenant consent subject mismatch"
                        );
                        SourcePrincipal {
                            kind: Principal::Tenant,
                            id: tenant.into(),
                            email: None,
                        }
                    }
                    Some("Principal") => SourcePrincipal {
                        kind: Principal::User,
                        id: uuid(row, "principalId")?,
                        email: None,
                    },
                    _ => anyhow::bail!("OAuth unsupported consent type"),
                };
                (
                    principal,
                    text(row, "scope", 65536)?
                        .split_ascii_whitespace()
                        .map(str::to_owned)
                        .collect(),
                )
            } else {
                ensure!(
                    uuid(row, "principalId")? == app.id
                        && row["principalType"] == "ServicePrincipal",
                    "OAuth application grant subject mismatch"
                );
                let role = uuid::Uuid::parse_str(&text(row, "appRoleId", 36)?)?.to_string();
                let permission = roles
                    .get(&(resource.clone(), role.clone()))
                    .cloned()
                    .unwrap_or(role);
                (
                    SourcePrincipal {
                        kind: Principal::ServicePrincipal,
                        id: app.id.clone(),
                        email: None,
                    },
                    vec![permission],
                )
            };
            Ok(SourceRecord::Grant {
                app: app.clone(),
                grant: SourceGrant {
                    id: text(row, "id", 512)?,
                    principal,
                    resource_id: Some(resource),
                    permissions,
                    revoked_at: None,
                    reported_status: None,
                },
            })
        })
        .collect::<Result<Vec<_>>>()
}
pub(super) fn project_sign_ins(
    rows: &[Value],
    app: &SourceApplication,
) -> Result<Vec<SourceRecord>> {
    let client_id = app.client_id.as_deref().context("Entra client ID")?;
    rows.iter()
        .map(|row| -> Result<_> {
            ensure!(
                uuid(row, "appId")? == client_id,
                "OAuth sign-in application mismatch"
            );
            let code = u32::try_from(
                row["status"]["errorCode"]
                    .as_u64()
                    .context("OAuth sign-in outcome missing")?,
            )?;
            let resource = if row.get("resourceId").is_none_or(Value::is_null) {
                None
            } else {
                Some(uuid(row, "resourceId")?)
            };
            Ok(SourceRecord::SignIn {
                app: app.clone(),
                sign_in: SourceSignIn {
                    id: uuid(row, "id")?,
                    principal: SourcePrincipal {
                        kind: Principal::User,
                        id: uuid(row, "userId")?,
                        email: optional(row, "userPrincipalName", 320)?
                            .filter(|v| oauth::principal_email(v).is_some()),
                    },
                    resource_id: resource,
                    at: text(row, "createdDateTime", 64)?.parse()?,
                    succeeded: code == 0,
                    error_code: Some(code),
                },
            })
        })
        .collect::<Result<Vec<_>>>()
}

#[cfg(test)]
async fn collect(
    client: &reqwest::Client,
    origin: &str,
    token: &str,
    tenant: &str,
    now: DateTime<Utc>,
    sign_ins: bool,
    window: i64,
) -> Collection {
    crate::oauth_paging::testing::collect(
        client,
        origin,
        token,
        OAuthProvider::Entra,
        tenant,
        now,
        sign_ins,
        window,
        &[],
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, extract::Query, http::StatusCode, routing::get};
    use serde_json::json;
    const TENANT: &str = "33333333-3333-4333-8333-333333333333";
    const SP: &str = "11111111-1111-4111-8111-111111111111";
    const CLIENT: &str = "22222222-2222-4222-8222-222222222222";
    const USER: &str = "44444444-4444-4444-8444-444444444444";
    const RESOURCE: &str = "55555555-5555-4555-8555-555555555555";
    fn now() -> DateTime<Utc> {
        "2026-10-28T12:00:00Z".parse().unwrap()
    }
    fn principal() -> Value {
        json!({"id":SP,"appId":CLIENT,"displayName":"ChatGPT","publisherName":"OpenAI","homepage":"https://openai.com/","accountEnabled":true,"appRoles":[]})
    }
    fn fixture(deny_grants: bool, at: DateTime<Utc>) -> Router {
        Router::new()
        .route("/v1.0/applications",get(||async{Json(json!({"value":[]}))}))
        .route("/v1.0/servicePrincipals",get(||async{Json(json!({"value":[principal(),{"id":RESOURCE,"appId":"77777777-7777-4777-8777-777777777777","displayName":"Ordinary CANARY","appRoles":[{"id":"88888888-8888-4888-8888-888888888888","value":"Files.Read.All"}]}]}))}))
        .route("/v1.0/oauth2PermissionGrants",get(move |Query(query):Query<BTreeMap<String,String>>|async move{
            assert_eq!(query["$filter"],format!("clientId eq '{SP}'"));
            if deny_grants {(StatusCode::FORBIDDEN,Json(json!({"error":{"message":"SECRET-CANARY"}})))} else {(StatusCode::OK,Json(json!({"value":[{"id":"delegated-1","clientId":SP,"resourceId":RESOURCE,"consentType":"Principal","principalId":USER,"scope":"User.Read Files.Read"},{"id":"delegated-tenant","clientId":SP,"resourceId":RESOURCE,"consentType":"AllPrincipals","principalId":null,"scope":"User.Read"}]})))}
        }))
        .route(&format!("/v1.0/servicePrincipals/{SP}/appRoleAssignments"),get(||async{Json(json!({"value":[{"id":"role-assignment","principalId":SP,"principalType":"ServicePrincipal","resourceId":RESOURCE,"appRoleId":"88888888-8888-4888-8888-888888888888"}]}))}))
        .route("/v1.0/auditLogs/signIns",get(move |Query(query):Query<BTreeMap<String,String>>|async move {
            assert!(query["$filter"].contains(CLIENT));assert!(!query.contains_key("$select"));
            Json(json!({"value":[{"id":"99999999-9999-4999-8999-999999999999","appId":CLIENT,"userId":USER,"userPrincipalName":"person@example.test","createdDateTime":at-Duration::minutes(5),"resourceId":RESOURCE,"status":{"errorCode":50076},"authenticationDetails":"SECRET-CANARY"}]}))
        }))
    }
    async fn serve(router: Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        (
            origin,
            tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap();
            }),
        )
    }
    fn normalize(collection: &Collection) -> tally_connectors::VendorImportOutcome {
        oauth::import_json(
            &serde_json::to_vec(&oauth::PagedCollection::single(collection.clone())).unwrap(),
            OAuthProvider::Entra,
            &VendorImportConfig {
                installation_id: uuid::Uuid::from_u128(1),
                connector_instance_id: uuid::Uuid::from_u128(2),
                implementation_version: "test".into(),
                source_lineage_id: None,
                received_at: collection.observed_at,
                checkpoint: tally_connectors::Cursor("fixture".into()),
                pseudonymization_key: PseudonymizationKey::new(&[7; 32]).unwrap(),
            },
        )
        .unwrap()
    }
    #[tokio::test]
    #[ignore = "requires disposable TALLY_OAUTH_PAGES_TEST_POSTGRES_URL"]
    async fn entra_http_collection_keeps_subjects_roles_signins_and_privacy_distinct() {
        let (origin, task) = serve(fixture(false, now())).await;
        let result = collect(
            &reqwest::Client::new(),
            &origin,
            "fixture",
            TENANT,
            now(),
            true,
            86400,
        )
        .await;
        task.abort();
        assert_eq!(result.datasets.len(), 6);
        let normalized = normalize(&result);
        let data = serde_json::to_string(&normalized.batch.observations).unwrap();
        assert!(!data.contains("CANARY"));
        assert!(data.contains("88888888-8888-4888-8888-888888888888"));
        let grants: Vec<_> = normalized
            .batch
            .observations
            .iter()
            .filter(|o| {
                matches!(
                    o.oauth.as_ref().unwrap().evidence,
                    tally_core::OAuthEvidence::Grant(_)
                )
            })
            .collect();
        assert_eq!(grants.len(), 3);
        assert!(grants.iter().all(|o| o.actor.identity.is_none()));
        let signin = normalized
            .batch
            .observations
            .iter()
            .find(|o| o.kind == tally_core::ObservationKind::OAuthSignIn)
            .unwrap();
        assert_eq!(
            signin.actor.identity.as_ref().unwrap().email.as_deref(),
            Some("person@example.test")
        );
        assert!(!signin.service.ai_request);
        assert_eq!(
            result
                .datasets
                .iter()
                .find(|d| d.dataset == Dataset::ServicePrincipalSignIns)
                .unwrap()
                .status,
            Status::Unsupported
        );
    }
    #[tokio::test]
    #[ignore = "requires disposable TALLY_OAUTH_PAGES_TEST_POSTGRES_URL"]
    async fn denied_grants_preserve_other_datasets_and_signin_opt_out_is_explicit() {
        let (origin, task) = serve(fixture(true, now())).await;
        let result = collect(
            &reqwest::Client::new(),
            &origin,
            "fixture",
            TENANT,
            now(),
            false,
            86400,
        )
        .await;
        task.abort();
        normalize(&result);
        assert_eq!(
            result
                .datasets
                .iter()
                .find(|d| d.dataset == Dataset::DelegatedGrants)
                .unwrap()
                .status,
            Status::AccessDenied
        );
        assert_eq!(
            result
                .datasets
                .iter()
                .find(|d| d.dataset == Dataset::AppRoleAssignments)
                .unwrap()
                .status,
            Status::Complete
        );
        assert_eq!(
            result
                .datasets
                .iter()
                .find(|d| d.dataset == Dataset::UserSignIns)
                .unwrap()
                .status,
            Status::NotCollected
        );
    }
    #[tokio::test]
    #[ignore = "requires disposable TALLY_OAUTH_PAGES_TEST_POSTGRES_URL"]
    async fn pagination_later_failure_does_not_publish_partial_app_membership() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let next = format!("{origin}/v1.0/servicePrincipals?$skiptoken=second");
        let router = Router::new().route(
            "/v1.0/servicePrincipals",
            get(move |Query(query): Query<BTreeMap<String, String>>| {
                let next = next.clone();
                async move {
                    if query.contains_key("$skiptoken") {
                        (StatusCode::FORBIDDEN, Json(json!({"error":"DENIED"})))
                    } else {
                        (
                            StatusCode::OK,
                            Json(json!({"value":[principal()],"@odata.nextLink":next})),
                        )
                    }
                }
            }),
        );
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let result = collect(
            &reqwest::Client::new(),
            &origin,
            "fixture",
            TENANT,
            now(),
            false,
            86400,
        )
        .await;
        task.abort();
        let scope = result
            .datasets
            .iter()
            .find(|d| d.dataset == Dataset::ServicePrincipals)
            .unwrap();
        assert_eq!(scope.status, Status::AccessDenied);
        assert!(scope.records.is_empty());
    }
    #[tokio::test]
    #[ignore = "requires disposable TALLY_OAUTH_PAGES_TEST_POSTGRES_URL"]
    async fn unsafe_paging_is_incomplete() {
        let(origin,task)=serve(Router::new().route("/v1.0/servicePrincipals",get(||async{Json(json!({"value":[principal()],"@odata.nextLink":"https://attacker.invalid/v1.0/servicePrincipals"}))}))).await;
        let result = collect(
            &reqwest::Client::new(),
            &origin,
            "fixture",
            TENANT,
            now(),
            false,
            86400,
        )
        .await;
        task.abort();
        let scope = result
            .datasets
            .iter()
            .find(|d| d.dataset == Dataset::ServicePrincipals)
            .unwrap();
        assert_eq!(scope.status, Status::Incomplete);
        assert!(scope.records.is_empty());
    }
    #[tokio::test]
    #[ignore = "requires disposable native HTTPS TALLY_OAUTH_E2E_API_URL, TALLY_OAUTH_E2E_SOURCE and TALLY_SECRET_KEY"]
    async fn oauth_http_collection_to_authenticated_native_api() {
        let api = reqwest::Url::parse(&std::env::var("TALLY_OAUTH_E2E_API_URL").unwrap()).unwrap();
        assert_eq!(api.scheme(), "https");
        assert_eq!(api.host_str(), Some("127.0.0.1"));
        let source =
            uuid::Uuid::parse_str(&std::env::var("TALLY_OAUTH_E2E_SOURCE").unwrap()).unwrap();
        let import_token = tally_config::SecretCipher::from_env()
            .unwrap()
            .collector_import_token();
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let at = Utc::now() - Duration::minutes(1);
        let (origin, task) = serve(fixture(false, at)).await;
        let collection = collect(&client, &origin, "fixture", TENANT, at, true, 86400).await;
        task.abort();
        normalize(&collection);
        let data =
            serde_json::to_string(&oauth::PagedCollection::single(collection.clone())).unwrap();
        assert!(!data.contains("CANARY"));
        let request = json!({"adapter":"entra_oauth","connector_instance_id":source,"friendly_name":"Entra OAuth · synthetic preview","checkpoint":format!("oauth:{}",at.timestamp_millis()),"data":data});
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
