//! Read-only Entra acquisition, with independent, fail-closed dataset completeness.
use crate::{JobCredentials, PreparedJob, VendorAdapter};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use tally_connectors::{
    PseudonymizationKey, VendorImportConfig,
    oauth::{
        self, CollectedDataset, Collection, SourceApplication, SourceGrant, SourcePrincipal,
        SourceRecord, SourceSignIn,
    },
};
use tally_core::{
    OAuthCollectionStatus as Status, OAuthDataset as Dataset, OAuthPrincipalKind as Principal,
    OAuthProvider,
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
        .map_err(|_| "oauth_collection_failed")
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
    let token = crate::graph::application_token(
        client,
        tenant,
        credentials
            .require("client_id")
            .map_err(|_| anyhow::anyhow!("OAuth client missing"))?,
        credentials
            .require("client_secret")
            .map_err(|_| anyhow::anyhow!("OAuth secret missing"))?,
    )
    .await?;
    let now = Utc::now();
    let sign_ins = job.config_refs["collect_sign_ins"]
        .as_bool()
        .unwrap_or(false);
    let window = job.config_refs["sign_in_window_seconds"]
        .as_u64()
        .unwrap_or(86400);
    ensure!((300..=604_800).contains(&window), "invalid sign-in window");
    let collection = collect(
        client,
        "https://graph.microsoft.com",
        &token,
        tenant,
        now,
        sign_ins,
        i64::try_from(window)?,
    )
    .await;
    let input = serde_json::to_vec(&collection)?;
    let identity = store.get_or_create_installation_identity().await?;
    let checkpoint = format!("oauth-v1:{}", now.timestamp_millis());
    let lineage = "oauth:entra".to_owned();
    let normalized = oauth::import_json(
        &input,
        OAuthProvider::Entra,
        &VendorImportConfig {
            installation_id: identity.installation_id,
            connector_instance_id: job.connector_instance_id,
            implementation_version: env!("CARGO_PKG_VERSION").into(),
            source_lineage_id: Some(lineage.clone()),
            received_at: now,
            checkpoint: tally_connectors::Cursor(checkpoint.clone()),
            pseudonymization_key: PseudonymizationKey::new(identity.pseudonymization_key())?,
        },
    )?;
    Ok(PreparedJob::Source {
        descriptor: oauth::descriptor(OAuthProvider::Entra),
        adapter: VendorAdapter::EntraOAuth,
        input,
        checkpoint,
        source_lineage_id: lineage,
        expected_canonical_digest: normalized.batch.receipt.canonical_digest,
        cloud: None,
        casb_account_id: None,
    })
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
async fn pages(
    client: &reqwest::Client,
    origin: &str,
    path: &str,
    query: &[(&str, String)],
    token: &str,
    budget: &mut usize,
) -> Result<Vec<Value>> {
    let mut url = reqwest::Url::parse(origin)?.join(path)?;
    url.query_pairs_mut()
        .extend_pairs(query.iter().map(|(k, v)| (*k, v)));
    let origin = url.origin();
    let path = url.path().to_owned();
    let mut visited = BTreeSet::new();
    let mut rows = Vec::new();
    let mut total_bytes = 0_usize;
    loop {
        ensure!(
            *budget > 0 && visited.insert(url.as_str().to_owned()),
            "OAuth pagination budget/cycle"
        );
        let mut value = None;
        for attempt in 0..3 {
            ensure!(*budget > 0, "OAuth request budget");
            *budget -= 1;
            let response = client.get(url.clone()).bearer_auth(token).send().await?;
            if (response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
                || response.status().is_server_error())
                && attempt < 2
            {
                let delay = response
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(1 << attempt)
                    .clamp(1, 30);
                tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
                continue;
            }
            let bytes = crate::pull_support::bounded_response(
                response.error_for_status()?,
                "OAuth dataset",
            )
            .await?;
            total_bytes += bytes.len();
            ensure!(
                total_bytes <= tally_connectors::MAX_IMPORT_BYTES,
                "OAuth dataset byte budget"
            );
            value = Some(serde_json::from_slice::<Value>(&bytes)?);
            break;
        }
        let value = value.context("OAuth retry budget")?;
        let page = value["value"]
            .as_array()
            .context("OAuth collection value missing")?;
        ensure!(rows.len() + page.len() <= 100_000, "OAuth dataset size");
        rows.extend(page.iter().cloned());
        let Some(next) = value.get("@odata.nextLink").filter(|v| !v.is_null()) else {
            break;
        };
        let next = reqwest::Url::parse(next.as_str().context("OAuth pagination link")?)?;
        ensure!(
            next.origin() == origin
                && next.path() == path
                && next.username().is_empty()
                && next.password().is_none()
                && next.fragment().is_none(),
            "OAuth unsafe pagination"
        );
        url = next;
    }
    Ok(rows)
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
fn app(row: &Value) -> Result<SourceApplication> {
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
fn finish(
    mut result: CollectedDataset,
    records: Result<Vec<SourceRecord>>,
    examined: usize,
) -> CollectedDataset {
    result.examined = u32::try_from(examined).unwrap_or(u32::MAX);
    match records {
        Ok(records) if records.len() <= 8000 => {
            result.records = records;
            result.status = Status::Complete;
        }
        Ok(_) => result.status = Status::Incomplete,
        Err(error) => result.status = failure(&error),
    }
    result
}
async fn applications(
    client: &reqwest::Client,
    origin: &str,
    token: &str,
    kind: Dataset,
    now: DateTime<Utc>,
    budget: &mut usize,
) -> (CollectedDataset, Vec<Value>) {
    let mut result = dataset(kind, "tenant", Status::NotCollected, now, 86400);
    let (path, fields) = if kind == Dataset::ApplicationRegistrations {
        (
            "/v1.0/applications",
            "id,appId,displayName,publisherDomain,web",
        )
    } else {
        (
            "/v1.0/servicePrincipals",
            "id,appId,displayName,publisherName,homepage,accountEnabled,appRoles",
        )
    };
    let rows = match pages(
        client,
        origin,
        path,
        &[("$select", fields.into()), ("$top", "100".into())],
        token,
        budget,
    )
    .await
    {
        Ok(rows) => rows,
        Err(error) => {
            result.status = failure(&error);
            return (result, vec![]);
        }
    };
    let parsed = rows.iter().map(app).collect::<Result<Vec<_>>>();
    let records = parsed.map(|apps| {
        apps.into_iter()
            .filter(|app| oauth::identify(app).is_some())
            .map(|app| SourceRecord::Application { app })
            .collect()
    });
    result = finish(result, records, rows.len());
    if result.status == Status::Complete {
        (result, rows)
    } else {
        (result, vec![])
    }
}
#[allow(clippy::too_many_arguments)] // One bounded acquisition context plus the exact app scope.
async fn grants(
    client: &reqwest::Client,
    origin: &str,
    token: &str,
    app: &SourceApplication,
    kind: Dataset,
    tenant: &str,
    roles: &BTreeMap<(String, String), String>,
    now: DateTime<Utc>,
    budget: &mut usize,
) -> CollectedDataset {
    let result = dataset(kind, &app.id, Status::NotCollected, now, 86400);
    let (path, query) = if kind == Dataset::DelegatedGrants {
        (
            "/v1.0/oauth2PermissionGrants".to_owned(),
            vec![("$filter", format!("clientId eq '{}'", app.id))],
        )
    } else {
        (
            format!("/v1.0/servicePrincipals/{}/appRoleAssignments", app.id),
            vec![],
        )
    };
    let rows = match pages(client, origin, &path, &query, token, budget).await {
        Ok(rows) => rows,
        Err(error) => {
            let mut result = result;
            result.status = failure(&error);
            return result;
        }
    };
    let parsed = rows
        .iter()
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
        .collect::<Result<Vec<_>>>();
    finish(result, parsed, rows.len())
}
async fn sign_ins(
    client: &reqwest::Client,
    origin: &str,
    token: &str,
    app: &SourceApplication,
    now: DateTime<Utc>,
    window: i64,
    budget: &mut usize,
) -> CollectedDataset {
    // Entra application parsing requires this authoritative client ID.
    let client_id = app.client_id.as_deref().expect("validated Entra client ID");
    let result = dataset(
        Dataset::UserSignIns,
        client_id,
        Status::NotCollected,
        now,
        window,
    );
    let filter = format!(
        "createdDateTime ge {} and createdDateTime le {} and appId eq '{}'",
        (now - Duration::seconds(window)).to_rfc3339(),
        now.to_rfc3339(),
        client_id
    );
    let rows = match pages(
        client,
        origin,
        "/v1.0/auditLogs/signIns",
        &[("$filter", filter), ("$top", "1000".into())],
        token,
        budget,
    )
    .await
    {
        Ok(rows) => rows,
        Err(error) => {
            let mut result = result;
            result.status = failure(&error);
            return result;
        }
    };
    let parsed = rows
        .iter()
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
        .collect::<Result<Vec<_>>>();
    finish(result, parsed, rows.len())
}

#[allow(clippy::too_many_lines)] // Independent datasets share one bounded request budget.
pub(crate) async fn collect(
    client: &reqwest::Client,
    origin: &str,
    token: &str,
    tenant: &str,
    now: DateTime<Utc>,
    include_sign_ins: bool,
    window: i64,
) -> Collection {
    let mut budget = 1000;
    let (registrations, _) = applications(
        client,
        origin,
        token,
        Dataset::ApplicationRegistrations,
        now,
        &mut budget,
    )
    .await;
    let (principals, raw) = applications(
        client,
        origin,
        token,
        Dataset::ServicePrincipals,
        now,
        &mut budget,
    )
    .await;
    let mut roles = BTreeMap::new();
    for row in &raw {
        if let (Ok(resource), Some(items)) = (uuid(row, "id"), row["appRoles"].as_array()) {
            for role in items {
                if let (Ok(id), Ok(name)) = (uuid(role, "id"), text(role, "value", 256)) {
                    roles.insert((resource.clone(), id), name);
                }
            }
        }
    }
    let apps: Vec<_> = principals
        .records
        .iter()
        .filter_map(|r| {
            if let SourceRecord::Application { app } = r {
                Some(app.clone())
            } else {
                None
            }
        })
        .collect();
    let parent_status = principals.status;
    let mut datasets = vec![registrations, principals];
    let mut signed_clients = BTreeSet::new();
    for app in &apps {
        for kind in [Dataset::DelegatedGrants, Dataset::AppRoleAssignments] {
            datasets.push(
                grants(
                    client,
                    origin,
                    token,
                    app,
                    kind,
                    tenant,
                    &roles,
                    now,
                    &mut budget,
                )
                .await,
            );
        }
        if signed_clients.insert(&app.client_id) {
            datasets.push(if include_sign_ins {
                sign_ins(client, origin, token, app, now, window, &mut budget).await
            } else {
                dataset(
                    Dataset::UserSignIns,
                    app.client_id.as_deref().expect("validated Entra client ID"),
                    Status::NotCollected,
                    now,
                    window,
                )
            });
        }
    }
    if apps.is_empty() {
        for kind in [
            Dataset::DelegatedGrants,
            Dataset::AppRoleAssignments,
            Dataset::UserSignIns,
        ] {
            // No app scopes were queried: never claim tenant-wide grant/sign-in completeness.
            datasets.push(dataset(
                kind,
                "unqueried",
                if parent_status == Status::Complete {
                    Status::NotCollected
                } else {
                    parent_status
                },
                now,
                window,
            ));
        }
    }
    datasets.push(dataset(
        Dataset::ServicePrincipalSignIns,
        "tenant",
        Status::Unsupported,
        now,
        window,
    ));
    Collection {
        provider: OAuthProvider::Entra,
        tenant_id: tenant.into(),
        observed_at: now,
        datasets,
    }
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
            &serde_json::to_vec(collection).unwrap(),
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
        assert!(data.contains("Files.Read.All"));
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
        let (mut budget, client) = (10, reqwest::Client::new());
        let (result, raw) = applications(
            &client,
            &origin,
            "fixture",
            Dataset::ServicePrincipals,
            now(),
            &mut budget,
        )
        .await;
        task.abort();
        assert_eq!(result.status, Status::AccessDenied);
        assert!(result.records.is_empty() && raw.is_empty());
        assert_eq!(budget, 8);
    }
    #[tokio::test]
    async fn unsafe_paging_and_exhausted_budget_are_incomplete() {
        let(origin,task)=serve(Router::new().route("/v1.0/servicePrincipals",get(||async{Json(json!({"value":[principal()],"@odata.nextLink":"https://attacker.invalid/v1.0/servicePrincipals"}))}))).await;
        let (mut budget, client) = (10, reqwest::Client::new());
        let (result, _) = applications(
            &client,
            &origin,
            "fixture",
            Dataset::ServicePrincipals,
            now(),
            &mut budget,
        )
        .await;
        assert_eq!(result.status, Status::Incomplete);
        assert!(result.records.is_empty());
        budget = 0;
        let (result, _) = applications(
            &client,
            &origin,
            "fixture",
            Dataset::ServicePrincipals,
            now(),
            &mut budget,
        )
        .await;
        assert_eq!(result.status, Status::Incomplete);
        task.abort();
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
        let data = serde_json::to_string(&collection).unwrap();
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
