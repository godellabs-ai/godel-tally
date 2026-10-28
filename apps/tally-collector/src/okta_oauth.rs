//! Agentless Okta application inventory, consent and refresh-token metadata.
use crate::{JobCredentials, PreparedJob, VendorAdapter};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use tally_connectors::{
    PseudonymizationKey, VendorImportConfig,
    oauth::{
        self, CollectedDataset, Collection, SourceApplication, SourceGrant, SourcePrincipal,
        SourceRecord, SourceTokenMetadata,
    },
};
use tally_core::{
    ApplicationProtocol as Protocol, OAuthCollectionStatus as Status, OAuthDataset as Dataset,
    OAuthPrincipalKind as Principal, OAuthProvider, OAuthReportedStatus,
};
use tally_store_postgres::{LeasedConnectorJob, PostgresStore};

const SCOPES: &str = "okta.apps.read okta.appGrants.read";
// Fits the existing atomic import limits: <=1003 scopes and <=9503 observations.
const MAX_APPS: usize = 500;
const MAX_METADATA: usize = 8000;

pub(crate) async fn prepare(
    store: &PostgresStore,
    credentials: &JobCredentials,
    client: &reqwest::Client,
    job: &LeasedConnectorJob,
) -> Result<PreparedJob, &'static str> {
    prepare_inner(store, credentials, client, job)
        .await
        .map_err(|_| "okta_oauth_collection_failed")
}
async fn prepare_inner(
    store: &PostgresStore,
    credentials: &JobCredentials,
    client: &reqwest::Client,
    job: &LeasedConnectorJob,
) -> Result<PreparedJob> {
    let provider = OAuthProvider::Okta;
    ensure!(
        job.connector_type == oauth::connector_type(provider),
        "Okta provider mismatch"
    );
    let origin = credentials
        .require("base_url")
        .map_err(anyhow::Error::msg)?;
    let client_id = credentials
        .require("client_id")
        .map_err(anyhow::Error::msg)?;
    let key_id = credentials.require("key_id").map_err(anyhow::Error::msg)?;
    let key = credentials
        .require("private_key_pem")
        .map_err(anyhow::Error::msg)?;
    ensure!(
        oauth::valid_okta_configuration(origin, client_id, key_id, key),
        "Invalid Okta configuration"
    );
    let origin = oauth::okta_origin(origin).context("Okta org origin")?;
    let token = access_token(client, &origin, client_id, key_id, key, Utc::now()).await?;
    let now = Utc::now();
    let mut collection = collect(client, &origin, &token, now).await;
    let now = Utc::now();
    collection.observed_at = now;
    let identity = store.get_or_create_installation_identity().await?;
    let input = serde_json::to_vec(&collection)?;
    let checkpoint = format!("oauth-v1:{}", now.timestamp_millis());
    let lineage = "oauth:okta".to_owned();
    let normalized = oauth::import_json(
        &input,
        provider,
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
        descriptor: oauth::descriptor(provider),
        adapter: VendorAdapter::OktaOAuth,
        input,
        checkpoint,
        source_lineage_id: lineage,
        expected_canonical_digest: normalized.batch.receipt.canonical_digest,
        cloud: None,
        casb_account_id: None,
    })
}

fn assertion(
    origin: &str,
    client_id: &str,
    key_id: &str,
    private_key: &str,
    now: DateTime<Utc>,
) -> Result<String> {
    let pem = pem::parse(private_key).context("Okta signing key format")?;
    let key = match pem.tag() {
        "PRIVATE KEY" => ring::signature::RsaKeyPair::from_pkcs8(pem.contents()),
        "RSA PRIVATE KEY" => ring::signature::RsaKeyPair::from_der(pem.contents()),
        _ => anyhow::bail!("Okta signing key must be RSA"),
    }
    .map_err(|_| anyhow::anyhow!("Invalid Okta RSA signing key"))?;
    let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(
        &json!({"alg":"RS256","typ":"JWT","kid":key_id}),
    )?);
    let claims=URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({"iss":client_id,"sub":client_id,"aud":format!("{origin}/oauth2/v1/token"),"iat":now.timestamp(),"exp":now.timestamp()+300,"jti":uuid::Uuid::new_v4().to_string()}))?);
    let message = format!("{header}.{claims}");
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        message.as_bytes(),
        &mut signature,
    )
    .map_err(|_| anyhow::anyhow!("Okta assertion signing failed"))?;
    Ok(format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature)))
}
async fn access_token(
    client: &reqwest::Client,
    origin: &str,
    client_id: &str,
    key_id: &str,
    key: &str,
    now: DateTime<Utc>,
) -> Result<String> {
    let assertion = assertion(origin, client_id, key_id, key, now)?;
    let response = client
        .post(format!("{origin}/oauth2/v1/token"))
        .form(&[
            ("grant_type", "client_credentials"),
            ("scope", SCOPES),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", assertion.as_str()),
        ])
        .send()
        .await?;
    let bytes = crate::pull_support::bounded_response(response, "Okta token response").await?;
    let value: Value = serde_json::from_slice(&bytes)?;
    ensure!(
        value["token_type"]
            .as_str()
            .is_some_and(|v| v.eq_ignore_ascii_case("bearer")),
        "Okta token type"
    );
    crate::oauth::text(&value, "access_token", 16384)
}

fn next_page(
    headers: &reqwest::header::HeaderMap,
    origin: &reqwest::Url,
    path: &str,
) -> Result<Option<reqwest::Url>> {
    let mut next = None;
    for value in headers.get_all(reqwest::header::LINK) {
        for part in value.to_str()?.split(',') {
            let mut fields = part.trim().split(';');
            let target = fields.next().context("Okta pagination link")?.trim();
            let is_next = fields.any(|p| {
                p.trim().strip_prefix("rel=").is_some_and(|rel| {
                    rel.trim_matches('"')
                        .split_whitespace()
                        .any(|r| r == "next")
                })
            });
            if !is_next {
                continue;
            }
            let target = target
                .strip_prefix('<')
                .and_then(|v| v.strip_suffix('>'))
                .context("Okta next link format")?;
            let url = reqwest::Url::parse(target)?;
            ensure!(
                next.is_none()
                    && url.origin() == origin.origin()
                    && url.path() == path
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none(),
                "Okta pagination scope"
            );
            next = Some(url);
        }
    }
    Ok(next)
}
async fn page(
    client: &reqwest::Client,
    url: &reqwest::Url,
    token: &str,
    budget: &mut usize,
) -> Result<reqwest::Response> {
    for attempt in 0..3 {
        ensure!(*budget > 0, "Okta request budget");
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
        return Ok(response.error_for_status()?);
    }
    anyhow::bail!("Okta retry budget")
}
async fn pages(
    client: &reqwest::Client,
    origin: &str,
    path: &str,
    token: &str,
    budget: &mut usize,
    limit: bool,
) -> Result<Vec<Value>> {
    let origin = reqwest::Url::parse(origin)?;
    let mut url = origin.join(path)?;
    if limit {
        url.query_pairs_mut().append_pair("limit", "200");
    }
    if path == "/api/v1/apps" {
        url.query_pairs_mut()
            .append_pair("includeNonDeleted", "true");
    }
    let mut visited = BTreeSet::new();
    let mut rows = Vec::new();
    let mut bytes = 0;
    loop {
        ensure!(visited.insert(url.to_string()), "Okta pagination cycle");
        let response = page(client, &url, token, budget).await?;
        let next = next_page(response.headers(), &origin, path)?;
        let body = crate::pull_support::bounded_response(response, "Okta dataset").await?;
        bytes += body.len();
        ensure!(
            bytes <= tally_connectors::MAX_IMPORT_BYTES,
            "Okta byte budget"
        );
        let part: Vec<Value> = serde_json::from_slice(&body)?;
        rows.extend(part);
        ensure!(rows.len() <= 100_000, "Okta row budget");
        if let Some(next) = next {
            url = next;
        } else {
            break;
        }
    }
    Ok(rows)
}
fn native_id(row: &Value, field: &str) -> Result<String> {
    let id = crate::oauth::text(row, field, 256)?;
    ensure!(
        id.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "Okta native identifier"
    );
    Ok(id)
}
fn application(row: &Value) -> Result<SourceApplication> {
    let protocol = match row["signOnMode"].as_str() {
        Some("OPENID_CONNECT") => Protocol::OpenIdConnect,
        Some("SAML_1_1") => Protocol::Saml11,
        Some("SAML_2_0") => Protocol::Saml2,
        Some("AUTO_LOGIN") => Protocol::AutoLogin,
        Some("BASIC_AUTH") => Protocol::BasicAuth,
        Some("BOOKMARK") => Protocol::Bookmark,
        Some("BROWSER_PLUGIN") => Protocol::BrowserPlugin,
        Some("SECURE_PASSWORD_STORE") => Protocol::SecurePasswordStore,
        Some("WS_FEDERATION") => Protocol::WsFederation,
        _ => anyhow::bail!("Okta sign-on protocol"),
    };
    let mut domains = Vec::new();
    // Only documented application URLs; do not retain redirects, credentials or arbitrary settings.
    let source_url = match protocol {
        Protocol::OpenIdConnect => row.pointer("/settings/oauthClient/client_uri"),
        Protocol::Bookmark => row.pointer("/settings/app/url"),
        _ => None,
    };
    if let Some(value) = source_url
        .and_then(Value::as_str)
        .filter(|v| v.len() <= 4096)
        && let Ok(url) = reqwest::Url::parse(value)
        && matches!(url.scheme(), "https" | "http")
        && let Some(host) = url.host_str()
        && tally_core::Hostname::parse(host).is_ok()
    {
        domains.push(host.to_owned());
    }
    Ok(SourceApplication {
        id: native_id(row, "id")?,
        client_id: if protocol.is_oauth() {
            Some(native_id(&row["credentials"]["oauthClient"], "client_id")?)
        } else {
            None
        },
        protocol: Some(protocol),
        name: crate::oauth::text(row, "label", 256)?,
        publisher: None,
        enabled: match row["status"].as_str() {
            Some("ACTIVE") => Some(true),
            Some("INACTIVE") => Some(false),
            _ => None,
        },
        domains,
    })
}
fn issuer(row: &Value) -> Result<String> {
    let issuer = crate::oauth::text(row, "issuer", 512)?;
    let url = reqwest::Url::parse(&issuer)?;
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "Okta issuer metadata"
    );
    Ok(issuer)
}
fn reported_status(row: &Value) -> Result<OAuthReportedStatus> {
    match row["status"].as_str() {
        Some("ACTIVE") => Ok(OAuthReportedStatus::Active),
        Some("REVOKED") => Ok(OAuthReportedStatus::Revoked),
        _ => anyhow::bail!("Okta reported status"),
    }
}
fn timestamp(row: &Value, field: &str) -> Result<Option<DateTime<Utc>>> {
    row.get(field)
        .filter(|v| !v.is_null())
        .map(|v| {
            v.as_str()
                .context("Okta timestamp")?
                .parse()
                .map_err(Into::into)
        })
        .transpose()
}
fn metadata(row: &Value, app: &SourceApplication, dataset: Dataset) -> Result<SourceRecord> {
    ensure!(
        Some(native_id(row, "clientId")?.as_str()) == app.client_id.as_deref(),
        "Okta client mismatch"
    );
    let id = native_id(row, "id")?;
    let reported_status = reported_status(row)?;
    let issuer = issuer(row)?;
    if dataset == Dataset::ApplicationGrants {
        let (kind, subject_id) = match row["source"].as_str() {
            Some("ADMIN") => (Principal::ServicePrincipal, app.id.clone()),
            Some("END_USER") => (Principal::User, native_id(row, "userId")?),
            _ => anyhow::bail!("Okta consent source"),
        };
        let permission = crate::oauth::text(row, "scopeId", 256)?;
        ensure!(
            !permission
                .chars()
                .any(|c| c.is_control() || c.is_whitespace()),
            "Okta grant permission"
        );
        Ok(SourceRecord::Grant {
            app: app.clone(),
            grant: SourceGrant {
                id,
                principal: SourcePrincipal {
                    kind,
                    id: subject_id,
                    email: None,
                },
                resource_id: Some(issuer),
                permissions: vec![permission],
                revoked_at: None,
                reported_status: Some(reported_status),
            },
        })
    } else {
        let permissions = row["scopes"]
            .as_array()
            .context("Okta token scopes")?
            .iter()
            .map(|v| v.as_str().map(str::to_owned).context("Okta token scope"))
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            permissions.len() <= 512
                && permissions.iter().all(|v| !v.is_empty()
                    && v.len() <= 256
                    && !v.chars().any(|c| c.is_control() || c.is_whitespace())),
            "Okta token scopes"
        );
        let created_at = timestamp(row, "created")?;
        let expires_at = timestamp(row, "expiresAt")?;
        ensure!(
            !matches!((created_at,expires_at),(Some(created),Some(expires)) if expires<created)
                && created_at.is_none_or(|at| at <= Utc::now() + chrono::Duration::minutes(5)),
            "Okta token timestamp range"
        );
        Ok(SourceRecord::TokenMetadata {
            app: app.clone(),
            token: SourceTokenMetadata {
                id,
                principal: SourcePrincipal {
                    kind: Principal::User,
                    id: native_id(row, "userId")?,
                    email: None,
                },
                issuer,
                permissions,
                created_at,
                expires_at,
                reported_status,
            },
        })
    }
}
fn dataset(kind: Dataset, scope: &str, status: Status, now: DateTime<Utc>) -> CollectedDataset {
    crate::oauth::dataset(kind, scope, status, now, 86400)
}
async fn applications(
    client: &reqwest::Client,
    origin: &str,
    token: &str,
    now: DateTime<Utc>,
    budget: &mut usize,
) -> CollectedDataset {
    let mut result = dataset(
        Dataset::ApplicationRegistrations,
        "tenant",
        Status::Incomplete,
        now,
    );
    let rows = match pages(client, origin, "/api/v1/apps", token, budget, true).await {
        Ok(rows) => rows,
        Err(e) => {
            result.status = crate::oauth::failure(&e);
            return result;
        }
    };
    result.examined = u32::try_from(rows.len()).unwrap_or(u32::MAX);
    let parsed = (|| -> Result<Vec<SourceRecord>> {
        let mut ids = BTreeSet::new();
        let mut records = Vec::new();
        for row in &rows {
            let app = application(row)?;
            ensure!(ids.insert(app.id.clone()), "Okta duplicate application");
            if oauth::identify(&app).is_some() {
                records.push(SourceRecord::Application { app });
            }
            ensure!(records.len() <= MAX_APPS, "Okta matched application budget");
        }
        Ok(records)
    })();
    if let Ok(records) = parsed {
        result.status = Status::Complete;
        result.records = records;
    }
    result
}
async fn scoped_metadata(
    client: &reqwest::Client,
    origin: &str,
    token: &str,
    app: &SourceApplication,
    kind: Dataset,
    now: DateTime<Utc>,
    budget: &mut usize,
) -> CollectedDataset {
    let mut result = dataset(kind, &app.id, Status::Unsupported, now);
    if app.client_id.is_none() {
        return result;
    }
    let path = format!(
        "/api/v1/apps/{}/{}",
        app.id,
        if kind == Dataset::ApplicationGrants {
            "grants"
        } else {
            "tokens"
        }
    );
    let rows = match pages(
        client,
        origin,
        &path,
        token,
        budget,
        kind == Dataset::RefreshTokens,
    )
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            result.status = crate::oauth::failure(&e);
            return result;
        }
    };
    result.examined = u32::try_from(rows.len()).unwrap_or(u32::MAX);
    let parsed = rows
        .iter()
        .map(|row| metadata(row, app, kind))
        .collect::<Result<Vec<_>>>();
    result.status = Status::Incomplete;
    if let Ok(records) = parsed {
        let mut ids = BTreeSet::new();
        if records.iter().all(|r| {
            ids.insert(match r {
                SourceRecord::Grant { grant, .. } => &grant.id,
                SourceRecord::TokenMetadata { token, .. } => &token.id,
                _ => unreachable!(),
            })
        }) {
            result.status = Status::Complete;
            result.records = records;
        }
    }
    result
}
pub(crate) async fn collect(
    client: &reqwest::Client,
    origin: &str,
    token: &str,
    now: DateTime<Utc>,
) -> Collection {
    let mut budget = 4000;
    let apps = applications(client, origin, token, now, &mut budget).await;
    let mut datasets = Vec::new();
    let mut metadata_count = 0;
    for record in &apps.records {
        let SourceRecord::Application { app } = record else {
            continue;
        };
        for kind in [Dataset::ApplicationGrants, Dataset::RefreshTokens] {
            let mut scoped =
                scoped_metadata(client, origin, token, app, kind, now, &mut budget).await;
            if metadata_count + scoped.records.len() > MAX_METADATA {
                scoped.status = Status::Incomplete;
                scoped.records.clear();
            }
            metadata_count += scoped.records.len();
            datasets.push(scoped);
        }
    }
    if apps.records.is_empty() {
        for kind in [Dataset::ApplicationGrants, Dataset::RefreshTokens] {
            datasets.push(dataset(
                kind,
                "unqueried",
                if apps.status == Status::Complete {
                    Status::NotCollected
                } else {
                    apps.status
                },
                now,
            ));
        }
    }
    datasets.push(apps);
    datasets.push(dataset(
        Dataset::UserSignIns,
        "tenant",
        Status::Unsupported,
        now,
    ));
    datasets.push(dataset(
        Dataset::ServicePrincipalSignIns,
        "tenant",
        Status::Unsupported,
        now,
    ));
    Collection {
        provider: OAuthProvider::Okta,
        tenant_id: origin.to_owned(),
        observed_at: now,
        datasets,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        extract::{Request, State},
        http::{Method, StatusCode},
        response::IntoResponse,
        routing::any,
    };
    use ring::signature::KeyPair;
    use tally_core::OAuthEvidence;
    const KEY: &str = include_str!("../tests/fixtures/okta-test-only.pem");

    #[allow(clippy::too_many_lines)] // One local server exercises the source HTTP contract.
    async fn fixture(mode: &'static str) -> (String, tokio::task::JoinHandle<()>) {
        #[allow(clippy::too_many_lines)]
        async fn handle(
            State((origin, mode)): State<(String, &'static str)>,
            request: Request,
        ) -> axum::response::Response {
            let path = request.uri().path().to_owned();
            let query = request.uri().query().unwrap_or_default().to_owned();
            if path == "/oauth2/v1/token" {
                assert_eq!(request.method(), Method::POST);
                let body = axum::body::to_bytes(request.into_body(), 32768)
                    .await
                    .unwrap();
                let fields = url::form_urlencoded::parse(&body)
                    .into_owned()
                    .collect::<std::collections::BTreeMap<_, _>>();
                assert_eq!(fields["grant_type"], "client_credentials");
                assert_eq!(fields["scope"], SCOPES);
                assert_eq!(
                    fields["client_assertion_type"],
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                );
                let jwt = &fields["client_assertion"];
                let parts = jwt.split('.').collect::<Vec<_>>();
                assert_eq!(parts.len(), 3);
                let header: Value =
                    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
                assert_eq!(
                    header,
                    json!({"alg":"RS256","typ":"JWT","kid":"fixture-key"})
                );
                let claims: Value =
                    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
                assert_eq!(claims["iss"], "fixture-client");
                assert_eq!(claims["sub"], "fixture-client");
                assert_eq!(claims["aud"], format!("{origin}/oauth2/v1/token"));
                assert_eq!(
                    claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
                    300
                );
                assert!(uuid::Uuid::parse_str(claims["jti"].as_str().unwrap()).is_ok());
                let key =
                    ring::signature::RsaKeyPair::from_pkcs8(pem::parse(KEY).unwrap().contents())
                        .unwrap();
                ring::signature::UnparsedPublicKey::new(
                    &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                    key.public_key().as_ref(),
                )
                .verify(
                    format!("{}.{}", parts[0], parts[1]).as_bytes(),
                    &URL_SAFE_NO_PAD.decode(parts[2]).unwrap(),
                )
                .unwrap();
                return Json(
                    json!({"access_token":"fixture-token","token_type":"Bearer","expires_in":3600}),
                )
                .into_response();
            }
            assert_eq!(request.method(), Method::GET);
            assert_eq!(request.headers()["authorization"], "Bearer fixture-token");
            if path == "/api/v1/apps" {
                assert!(query.contains("limit=200") && query.contains("includeNonDeleted=true"));
                if mode == "apps-denied" {
                    return StatusCode::FORBIDDEN.into_response();
                }
                if mode == "empty" {
                    return Json(json!([])).into_response();
                }
                let second = query.contains("after=page2");
                if second && mode == "partial" {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                let mut response=Json(if second {json!([
                    {"id":"saml1","label":"Claude","signOnMode":"SAML_2_0","status":"ACTIVE"},
                    {"id":"bookmark1","label":"Internal AI","signOnMode":"BOOKMARK","status":"INACTIVE","settings":{"app":{"url":"https://chatgpt.com/?secret=PRIVATE-URL-CANARY"}}},
                    {"id":"unrelated1","label":"UNRELATED-CANARY","signOnMode":"BASIC_AUTH","credentials":{"password":"SECRET-CANARY"}}
                ])} else {json!([{"id":"app1","label":"ChatGPT","signOnMode":"OPENID_CONNECT","status":"ACTIVE","credentials":{"oauthClient":{"client_id":"client1","client_secret":"SECRET-CANARY"}},"settings":{"oauthClient":{"client_uri":"https://openai.com"}}}])}).into_response();
                if !second || mode == "cycle" {
                    let next = if mode == "foreign" {
                        "https://attacker.example/api/v1/apps?after=page2".into()
                    } else if mode == "wrong-path" {
                        format!("{origin}/api/v1/users?after=page2")
                    } else {
                        format!("{origin}/api/v1/apps?limit=200&includeNonDeleted=true&after=page2")
                    };
                    response.headers_mut().insert(
                        "link",
                        format!("<{origin}/api/v1/apps>; rel=\"self\", <{next}>; rel=\"next\"")
                            .parse()
                            .unwrap(),
                    );
                }
                return response;
            }
            if path == "/api/v1/apps/app1/grants" {
                if mode == "grants-denied" {
                    return StatusCode::FORBIDDEN.into_response();
                }
                if mode == "no-metadata" {
                    return Json(json!([])).into_response();
                }
                return Json(json!([
                    {"id":"grant1","clientId":if mode=="wrong-client"{"other"}else{"client1"},"issuer":"https://fixture.okta.com","scopeId":"openid","source":"END_USER","status":"ACTIVE","userId":"user1","createdBy":{"id":"ADMIN-PRIVATE-CANARY"}},
                    {"id":"grant2","clientId":"client1","issuer":"https://fixture.okta.com","scopeId":"okta.users.read","source":"ADMIN","status":"REVOKED","createdBy":{"id":"ADMIN-PRIVATE-CANARY"},"lastUpdated":"2026-01-01T00:00:00Z"}
                ])).into_response();
            }
            if path == "/api/v1/apps/app1/tokens" {
                assert!(query.contains("limit=200"));
                if mode == "rate-limit" {
                    return (StatusCode::TOO_MANY_REQUESTS, [("retry-after", "1")]).into_response();
                }
                if mode == "no-metadata" {
                    return Json(json!([])).into_response();
                }
                return Json(json!([{"id":"token1","clientId":"client1","userId":"user2","issuer":"https://fixture.okta.com/oauth2/default","scopes":["openid","offline_access"],"status":"ACTIVE","created":"2026-01-01T00:00:00Z","expiresAt":if mode=="expired"{"2026-02-01T00:00:00Z"}else{"2027-01-01T00:00:00Z"},"refresh_token":"SECRET-CANARY","_embedded":{"secret":"EMBEDDED-CANARY"}}])).into_response();
            }
            panic!("Unexpected endpoint {path}")
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let state = (origin.clone(), mode);
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new()
                    .route("/{*path}", any(handle))
                    .with_state(state),
            )
            .await
            .unwrap();
        });
        (origin, task)
    }
    fn normalize(collection: &Collection) -> tally_connectors::VendorImportOutcome {
        let mut collection = collection.clone();
        collection.tenant_id = "https://fixture.okta.com".into();
        oauth::import_json(
            &serde_json::to_vec(&collection).unwrap(),
            OAuthProvider::Okta,
            &VendorImportConfig {
                installation_id: uuid::Uuid::from_u128(1),
                connector_instance_id: uuid::Uuid::from_u128(2),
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
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let result = collect(&client, &origin, "fixture-token", Utc::now()).await;
        task.abort();
        result
    }
    #[test]
    fn okta_application_ip_urls_do_not_invalidate_name_based_inventory() {
        let app=application(&json!({"id":"app1","label":"ChatGPT","signOnMode":"OPENID_CONNECT","credentials":{"oauthClient":{"client_id":"client1"}},"settings":{"oauthClient":{"client_uri":"https://[::1]:8080/private?secret=CANARY"}}})).unwrap();
        assert_eq!(app.domains, Vec::<String>::new());
        let now = Utc::now();
        let mut scope = dataset(
            Dataset::ApplicationRegistrations,
            "tenant",
            Status::Complete,
            now,
        );
        scope.examined = 1;
        scope.records = vec![SourceRecord::Application { app }];
        let result = normalize(&Collection {
            provider: OAuthProvider::Okta,
            tenant_id: "https://fixture.okta.com".into(),
            observed_at: now,
            datasets: vec![scope],
        });
        assert_eq!(result.batch.observations.len(), 2);
        assert!(
            !serde_json::to_string(&result.batch)
                .unwrap()
                .contains("CANARY")
        );
        assert_eq!(
            clap::ValueEnum::to_possible_value(&VendorAdapter::OktaOAuth)
                .unwrap()
                .get_name(),
            "okta-oauth"
        );
    }
    #[tokio::test]
    async fn okta_private_key_jwt_and_application_metadata_end_to_end() {
        let (origin, task) = fixture("normal").await;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let token = access_token(
            &client,
            &origin,
            "fixture-client",
            "fixture-key",
            KEY,
            Utc::now(),
        )
        .await
        .unwrap();
        let collection = collect(&client, &origin, &token, Utc::now()).await;
        task.abort();
        let result = normalize(&collection);
        let observations = &result.batch.observations;
        assert_eq!(
            observations
                .iter()
                .filter(|o| matches!(
                    o.oauth.as_ref().unwrap().evidence,
                    OAuthEvidence::Application
                ))
                .count(),
            3
        );
        assert_eq!(
            observations
                .iter()
                .filter(|o| matches!(o.oauth.as_ref().unwrap().evidence, OAuthEvidence::Grant(_)))
                .count(),
            2
        );
        assert_eq!(
            observations
                .iter()
                .filter(|o| matches!(
                    o.oauth.as_ref().unwrap().evidence,
                    OAuthEvidence::TokenMetadata(_)
                ))
                .count(),
            1
        );
        assert!(observations.iter().all(|o| o.actor.identity.is_none()
            && !o.service.ai_request
            && o.agent.key.is_none()
            && o.service.declared_model_id.is_none()));
        let saml = observations
            .iter()
            .find_map(|o| {
                o.oauth
                    .as_ref()
                    .unwrap()
                    .application
                    .as_ref()
                    .filter(|a| a.source_id == "saml1")
            })
            .unwrap();
        assert!(saml.client_id.is_none());
        assert_eq!(saml.protocol, Some(Protocol::Saml2));
        let admin = observations
            .iter()
            .find_map(|o| {
                if let OAuthEvidence::Grant(g) = &o.oauth.as_ref().unwrap().evidence {
                    (g.source_id == "grant2").then_some(g)
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(admin.principal.kind, Principal::ServicePrincipal);
        assert_eq!(admin.principal.source_id, "app1");
        assert_eq!(admin.reported_status, Some(OAuthReportedStatus::Revoked));
        assert!(admin.revoked_at.is_none());
        let retained = serde_json::to_string(&result.batch).unwrap();
        for canary in [
            "SECRET-CANARY",
            "EMBEDDED-CANARY",
            "UNRELATED-CANARY",
            "ADMIN-PRIVATE-CANARY",
            "PRIVATE-URL-CANARY",
        ] {
            assert!(!retained.contains(canary));
        }
    }
    #[tokio::test]
    async fn okta_partial_pagination_cannot_publish_membership() {
        for mode in ["apps-denied", "partial", "cycle", "foreign", "wrong-path"] {
            let collection = collection(mode).await;
            normalize(&collection);
            let apps = collection
                .datasets
                .iter()
                .find(|d| d.dataset == Dataset::ApplicationRegistrations)
                .unwrap();
            assert_eq!(
                apps.status,
                if mode == "apps-denied" {
                    Status::AccessDenied
                } else {
                    Status::Incomplete
                }
            );
            assert!(apps.records.is_empty());
        }
    }
    #[tokio::test]
    async fn okta_failed_scopes_are_independent_and_non_oauth_is_explicitly_unsupported() {
        for mode in [
            "grants-denied",
            "wrong-client",
            "rate-limit",
            "no-metadata",
            "expired",
        ] {
            let collection = collection(mode).await;
            normalize(&collection);
            let grants = collection
                .datasets
                .iter()
                .find(|d| d.dataset == Dataset::ApplicationGrants && d.scope_id == "app1")
                .unwrap();
            assert_eq!(
                grants.status,
                match mode {
                    "grants-denied" => Status::AccessDenied,
                    "wrong-client" => Status::Incomplete,
                    _ => Status::Complete,
                }
            );
            let tokens = collection
                .datasets
                .iter()
                .find(|d| d.dataset == Dataset::RefreshTokens && d.scope_id == "app1")
                .unwrap();
            assert_eq!(
                tokens.status,
                if mode == "rate-limit" {
                    Status::Incomplete
                } else {
                    Status::Complete
                }
            );
            assert!(
                collection
                    .datasets
                    .iter()
                    .filter(|d| d.scope_id == "saml1" || d.scope_id == "bookmark1")
                    .all(|d| d.status == Status::Unsupported && d.records.is_empty())
            );
        }
    }
    #[tokio::test]
    #[ignore = "requires disposable native HTTPS TALLY_OAUTH_E2E_API_URL, TALLY_OKTA_E2E_SOURCE and TALLY_SECRET_KEY"]
    async fn okta_oauth_http_collection_to_authenticated_native_api() {
        let api = reqwest::Url::parse(&std::env::var("TALLY_OAUTH_E2E_API_URL").unwrap()).unwrap();
        assert_eq!(api.scheme(), "https");
        assert_eq!(api.host_str(), Some("127.0.0.1"));
        let source =
            uuid::Uuid::parse_str(&std::env::var("TALLY_OKTA_E2E_SOURCE").unwrap()).unwrap();
        let import_token = tally_config::SecretCipher::from_env()
            .unwrap()
            .collector_import_token();
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let at = Utc::now() - chrono::Duration::minutes(1);
        let (origin, task) = fixture("normal").await;
        let mut collection = collect(&client, &origin, "fixture-token", at).await;
        collection.tenant_id = "https://tally-preview.okta.com".into();
        task.abort();
        normalize(&collection);
        let data = serde_json::to_string(&collection).unwrap();
        assert!(!data.contains("CANARY"));
        let request = json!({"adapter":"okta_oauth","connector_instance_id":source,"friendly_name":"Okta applications · synthetic preview","checkpoint":format!("oauth:{}",at.timestamp_millis()),"data":data});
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
