//! Bounded OAuth evidence projection. Raw provider responses, tokens and secrets are not imports.
use crate::{
    ConnectorDescriptor, ConnectorTransport, ObservationBatch, RedactionProof, ReplayCapability,
    VendorImportConfig, VendorImportError, VendorImportOutcome, VendorImportStats,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, sync::OnceLock};
use tally_core::{
    ApplicationProtocol, ConnectorRef, DigestAlgorithm, EvidenceReceipt, IdentityAuthority,
    IdentityObservation, IdentityRole, IdentitySubjectKind, OAuthApplication,
    OAuthCollectionStatus, OAuthDataset, OAuthEvidence, OAuthGrant, OAuthMembershipRef,
    OAuthObservation, OAuthPrincipal, OAuthPrincipalKind, OAuthProvider, OAuthReportedStatus,
    OAuthSignIn, OAuthSnapshot, OAuthTokenMetadata, Observation, ObservationKind,
};

pub fn provider_name(provider: OAuthProvider) -> &'static str {
    match provider {
        OAuthProvider::Entra => "entra",
        OAuthProvider::GoogleWorkspace => "google_workspace",
        OAuthProvider::Okta => "okta",
    }
}
pub fn connector_type(provider: OAuthProvider) -> &'static str {
    match provider {
        OAuthProvider::Entra => "entra_oauth_v1",
        OAuthProvider::GoogleWorkspace => "google_workspace_oauth_v1",
        OAuthProvider::Okta => "okta_oauth_v1",
    }
}
pub fn descriptor(provider: OAuthProvider) -> ConnectorDescriptor {
    ConnectorDescriptor { connector_type:connector_type(provider).into(), display_name:format!("{} OAuth discovery",provider_name(provider)), implementation_version:env!("CARGO_PKG_VERSION").into(), source_vendor:provider_name(provider).into(), source_product:"OAuth application, grant and sign-in metadata".into(), record_variants:vec!["oauth_inventory_v1".into()], transport:ConnectorTransport::Pull,
        required_permissions:vec![match provider { OAuthProvider::Entra=>"Application.Read.All for applications/service principals/app roles; Directory.Read.All for delegated grants; AuditLog.Read.All and eligible Entra license for optional user sign-ins",OAuthProvider::GoogleWorkspace=>"admin.directory.user.readonly and admin.directory.user.security",OAuthProvider::Okta=>"okta.apps.read and okta.appGrants.read with service-app admin resource roles; private_key_jwt authentication"}.into()],
        requested_fields:vec!["scoped application/client IDs, source-reported name and publisher, enabled state".into(),"grant IDs, resource IDs, bounded permissions and explicit grant subjects".into(),"supported sign-in IDs, principal, source time and outcome; dataset coverage".into()],
        prohibited_fields:vec!["access/refresh tokens, client secrets, certificate keys, raw configurations, prompts, responses, unrelated application/user history".into()], cursor_semantics:"Independent complete snapshots per dataset/scope; failed reads cannot retire prior membership; sign-ins use bounded time windows".into(), replay_capability:ReplayCapability::OverlapWindow,
        health_capabilities:vec!["per-dataset complete/denied/unsupported/incomplete/not-collected status".into()], coverage_capabilities:vec!["AI-capable application candidates, grants, supported authentication metadata; none establish AI usage or Tally sanctions".into()], privacy_contract:"Only typed, bounded metadata for matching applications survives; identification does not verify publisher ownership. Grant subjects are not request actors.".into() }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceApplication {
    pub id: String,
    pub client_id: Option<String>,
    pub protocol: Option<ApplicationProtocol>,
    pub name: String,
    pub publisher: Option<String>,
    pub enabled: Option<bool>,
    #[serde(default)]
    pub domains: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcePrincipal {
    pub kind: OAuthPrincipalKind,
    pub id: String,
    pub email: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceGrant {
    pub id: String,
    pub principal: SourcePrincipal,
    pub resource_id: Option<String>,
    pub permissions: Vec<String>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub reported_status: Option<OAuthReportedStatus>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceTokenMetadata {
    pub id: String,
    pub principal: SourcePrincipal,
    pub issuer: String,
    pub permissions: Vec<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub reported_status: OAuthReportedStatus,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSignIn {
    pub id: String,
    pub principal: SourcePrincipal,
    pub resource_id: Option<String>,
    pub at: DateTime<Utc>,
    pub succeeded: bool,
    pub error_code: Option<u32>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SourceRecord {
    Application {
        app: SourceApplication,
    },
    Grant {
        app: SourceApplication,
        grant: SourceGrant,
    },
    TokenMetadata {
        app: SourceApplication,
        token: SourceTokenMetadata,
    },
    SignIn {
        app: SourceApplication,
        sign_in: SourceSignIn,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectedDataset {
    pub dataset: OAuthDataset,
    pub scope_id: String,
    pub status: OAuthCollectionStatus,
    pub examined: u32,
    pub records: Vec<SourceRecord>,
    pub window_start: Option<DateTime<Utc>>,
    pub window_end: Option<DateTime<Utc>>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Collection {
    pub provider: OAuthProvider,
    pub tenant_id: String,
    pub observed_at: DateTime<Utc>,
    pub datasets: Vec<CollectedDataset>,
}

#[derive(Deserialize)]
struct Catalog {
    version: String,
    rules: Vec<Rule>,
}
#[derive(Deserialize)]
struct Rule {
    id: String,
    names: Vec<String>,
    domains: Vec<String>,
}
fn catalog() -> &'static Catalog {
    static C: OnceLock<Catalog> = OnceLock::new();
    C.get_or_init(|| {
        serde_json::from_str(include_str!("../../../registry-data/oauth-signatures.json"))
            .expect("validated OAuth signatures")
    })
}
pub fn signature_version() -> &'static str {
    &catalog().version
}
/// Adapted from Gate's most-specific dot-boundary domain matcher. Never matches lookalike suffixes.
pub fn identify(app: &SourceApplication) -> Option<(&'static str, &'static str)> {
    let matched = catalog()
        .rules
        .iter()
        .filter_map(|rule| {
            rule.domains
                .iter()
                .filter(|domain| {
                    app.domains.iter().any(|host| {
                        let host = host.trim_end_matches('.').to_ascii_lowercase();
                        host == **domain
                            || (host.len() > domain.len()
                                && host.ends_with(domain.as_str())
                                && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
                    })
                })
                .map(String::len)
                .max()
                .map(|length| (length, rule))
        })
        .max_by_key(|(length, _)| *length);
    matched
        .map(|(_, rule)| (rule.id.as_str(), "source_reported_domain"))
        .or_else(|| {
            catalog()
                .rules
                .iter()
                .find(|rule| {
                    rule.names
                        .iter()
                        .any(|name| app.name.trim().eq_ignore_ascii_case(name))
                })
                .map(|rule| (rule.id.as_str(), "source_reported_name"))
        })
}
pub fn principal_email(value: &str) -> Option<String> {
    crate::crowdstrike::recognized_email(value)
}
/// Domain-wide delegation is limited to explicit customer identity and Google's fixed token origin.
/// Credentials are validated here but are never part of normalized OAuth evidence.
pub fn valid_google_configuration(customer: &str, admin: &str, credentials: &str) -> bool {
    if customer.len() < 2
        || customer.len() > 128
        || !customer.starts_with('C')
        || !customer.bytes().all(|b| b.is_ascii_alphanumeric())
        || principal_email(admin).is_none()
        || credentials.len() > 32768
    {
        return false;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(credentials) else {
        return false;
    };
    value["type"] == "service_account"
        && value["token_uri"] == "https://oauth2.googleapis.com/token"
        && value["client_email"].as_str().is_some_and(|email| {
            principal_email(email).is_some() && email.ends_with(".iam.gserviceaccount.com")
        })
        && value["private_key"]
            .as_str()
            .is_some_and(|key| key.len() <= 16384 && key.starts_with("-----BEGIN PRIVATE KEY-----"))
        && value["private_key_id"].as_str().is_some_and(identifier)
}
fn bounded(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}
fn identifier(value: &str) -> bool {
    bounded(value, 512) && !value.chars().any(char::is_whitespace)
}
fn key(
    config: &VendorImportConfig,
    domain: &'static str,
    value: impl Serialize,
) -> Result<String, VendorImportError> {
    Ok(config.pseudonymization_key.pseudonym_exact(
        domain,
        &serde_json::to_string(&value).map_err(|_| VendorImportError::Serialization)?,
    ))
}
fn invalid() -> VendorImportError {
    VendorImportError::InvalidField {
        row: 1,
        field: "oauth_evidence",
    }
}
fn principal(
    source: &SourcePrincipal,
    collection: &Collection,
    application_key: &str,
    config: &VendorImportConfig,
) -> Result<OAuthPrincipal, VendorImportError> {
    if !identifier(&source.id)
        || (source.kind == OAuthPrincipalKind::Tenant
            && (source.id != collection.tenant_id || source.email.is_some()))
    {
        return Err(invalid());
    }
    if collection.provider == OAuthProvider::Entra
        && uuid::Uuid::parse_str(&source.id).map_or(true, |id| id.is_nil())
    {
        return Err(invalid());
    }
    let email = source
        .email
        .as_deref()
        .map(|value| crate::crowdstrike::recognized_email(value).ok_or_else(invalid))
        .transpose()?;
    let identity = if source.kind == OAuthPrincipalKind::Tenant {
        None
    } else {
        Some(IdentityObservation {
            subject_key: key(
                config,
                "oauth_principal",
                (
                    collection.provider,
                    &collection.tenant_id,
                    source.kind,
                    &source.id,
                ),
            )?,
            email,
            source_subject: Some(source.id.clone()),
            source_subject_kind: (source.kind == OAuthPrincipalKind::User)
                .then_some(IdentitySubjectKind::SourceUserId),
            authority: Some(IdentityAuthority::SourceNative),
            directory_key: if collection.provider == OAuthProvider::Entra {
                uuid::Uuid::parse_str(&source.id)
                    .ok()
                    .filter(|id| !id.is_nil())
                    .map(|id| {
                        config
                            .pseudonymization_key
                            .pseudonym_exact("entra_object", &id.to_string())
                    })
            } else {
                None
            },
            application_key: Some(application_key.into()),
            display_label: None,
        })
    };
    Ok(OAuthPrincipal {
        kind: source.kind,
        source_id: source.id.clone(),
        identity,
    })
}
fn observation(
    collection: &Collection,
    dataset: &CollectedDataset,
    payload: OAuthObservation,
    at: DateTime<Utc>,
    config: &VendorImportConfig,
) -> Result<Observation, VendorImportError> {
    let bytes =
        serde_json::to_vec(&(at, &payload)).map_err(|_| VendorImportError::Serialization)?;
    let digest = hex::encode(Sha256::digest(&bytes));
    let kind = if matches!(payload.evidence, OAuthEvidence::SignIn(_)) {
        ObservationKind::OAuthSignIn
    } else {
        ObservationKind::OAuthInventory
    };
    let mut o = Observation::new(
        config.installation_id,
        at,
        ConnectorRef {
            instance_id: config.connector_instance_id,
            connector_type: connector_type(collection.provider).into(),
            implementation_version: config.implementation_version.clone(),
            source_lineage_id: config.source_lineage_id.clone(),
        },
        kind,
        EvidenceReceipt::RecordDigest {
            algorithm: DigestAlgorithm::Sha256,
            digest: digest.clone(),
        },
    );
    o.observation_id = if matches!(payload.evidence, OAuthEvidence::SignIn(_)) {
        uuid::Uuid::new_v5(
            &config.connector_instance_id,
            format!(
                "oauth-sign-in:{}:{}",
                payload.scope_key,
                payload.entity_key.as_deref().ok_or_else(invalid)?
            )
            .as_bytes(),
        )
    } else {
        uuid::Uuid::new_v5(&config.connector_instance_id, digest.as_bytes())
    };
    o.received_at = config.received_at;
    o.saas.tenant_key = Some(key(
        config,
        "oauth_tenant",
        (collection.provider, &collection.tenant_id),
    )?);
    o.saas.application_key.clone_from(&payload.application_key);
    if collection.provider == OAuthProvider::Entra {
        let id = uuid::Uuid::parse_str(&collection.tenant_id).map_err(|_| invalid())?;
        if id.is_nil() {
            return Err(invalid());
        }
        o.inventory.directory_tenant_key = Some(
            config
                .pseudonymization_key
                .pseudonym_exact("entra_tenant", &id.to_string()),
        );
    }
    if let OAuthEvidence::SignIn(sign_in) = &payload.evidence {
        o.actor.identity.clone_from(&sign_in.principal.identity);
        o.inventory.user_role = Some(IdentityRole::RequestActor);
    }
    let _ = dataset;
    o.oauth = Some(payload);
    Ok(o)
}

fn canonical_entra_ids(collection: &mut Collection) -> Result<(), VendorImportError> {
    fn canonical(value: &mut String) -> Result<(), VendorImportError> {
        let id = uuid::Uuid::parse_str(value).map_err(|_| invalid())?;
        if id.is_nil() {
            return Err(invalid());
        }
        *value = id.to_string();
        Ok(())
    }
    if collection.provider != OAuthProvider::Entra {
        return Ok(());
    }
    canonical(&mut collection.tenant_id)?;
    for dataset in &mut collection.datasets {
        if !matches!(dataset.scope_id.as_str(), "tenant" | "unqueried") {
            canonical(&mut dataset.scope_id)?;
        }
        for record in &mut dataset.records {
            let app = match record {
                SourceRecord::Application { app } => app,
                SourceRecord::Grant { app, grant } => {
                    canonical(&mut grant.principal.id)?;
                    if let Some(resource) = &mut grant.resource_id {
                        canonical(resource)?;
                    }
                    app
                }
                SourceRecord::SignIn { app, sign_in } => {
                    canonical(&mut sign_in.principal.id)?;
                    if let Some(resource) = &mut sign_in.resource_id {
                        canonical(resource)?;
                    }
                    app
                }
                SourceRecord::TokenMetadata { .. } => return Err(invalid()),
            };
            canonical(&mut app.id)?;
            canonical(app.client_id.as_mut().ok_or_else(invalid)?)?;
        }
    }
    Ok(())
}

/// Reject inconsistent/oversized scope claims before publishing either evidence or membership.
/// # Errors
/// Returns invalid projection or batch errors. Incomplete datasets must contain no records.
#[allow(clippy::too_many_lines)]
pub fn import_json(
    input: &[u8],
    provider: OAuthProvider,
    config: &VendorImportConfig,
) -> Result<VendorImportOutcome, VendorImportError> {
    if input.len() > crate::MAX_IMPORT_BYTES {
        return Err(VendorImportError::ImportTooLarge(input.len()));
    }
    let mut collection: Collection =
        serde_json::from_slice(input).map_err(|_| VendorImportError::MalformedRecord { row: 1 })?;
    canonical_entra_ids(&mut collection)?;
    if provider == OAuthProvider::Okta {
        collection.tenant_id = okta_origin(&collection.tenant_id).ok_or_else(invalid)?;
    }
    if collection.provider != provider
        || !identifier(&collection.tenant_id)
        || collection.datasets.is_empty()
        || collection.datasets.len() > 2000
        || collection.observed_at > config.received_at + Duration::minutes(5)
    {
        return Err(invalid());
    }
    let mut observations = Vec::new();
    let mut scopes = BTreeSet::new();
    let mut read = 0_u64;
    for dataset in &collection.datasets {
        if !identifier(&dataset.scope_id)
            || !scopes.insert((dataset.dataset, &dataset.scope_id))
            || dataset.records.len() > dataset.examined as usize
            || dataset.records.len() > crate::MAX_BATCH_OBSERVATIONS
            || (dataset.status != OAuthCollectionStatus::Complete && !dataset.records.is_empty())
        {
            return Err(invalid());
        }
        if dataset.dataset.is_authentication() {
            if !matches!((dataset.window_start,dataset.window_end),(Some(start),Some(end)) if start<end && end<=collection.observed_at && end-start<=Duration::days(7))
            {
                return Err(invalid());
            }
        } else if dataset.window_start.is_some() || dataset.window_end.is_some() {
            return Err(invalid());
        }
        read += u64::from(dataset.examined);
        let scope_key = key(
            config,
            "oauth_scope",
            (
                provider,
                &collection.tenant_id,
                dataset.dataset,
                &dataset.scope_id,
            ),
        )?;
        let parent_application = if matches!(provider, OAuthProvider::Entra | OAuthProvider::Okta)
            && matches!(
                dataset.dataset,
                OAuthDataset::DelegatedGrants
                    | OAuthDataset::AppRoleAssignments
                    | OAuthDataset::ApplicationGrants
                    | OAuthDataset::RefreshTokens
            )
            && dataset.scope_id != "unqueried"
        {
            let scope_key = key(
                config,
                "oauth_scope",
                (
                    provider,
                    &collection.tenant_id,
                    if provider == OAuthProvider::Okta {
                        OAuthDataset::ApplicationRegistrations
                    } else {
                        OAuthDataset::ServicePrincipals
                    },
                    "tenant",
                ),
            )?;
            Some(OAuthMembershipRef {
                entity_key: key(config, "oauth_entity", (&scope_key, &dataset.scope_id))?,
                scope_key,
            })
        } else {
            None
        };
        let mut members = Vec::new();
        let mut ids = BTreeSet::new();
        for record in &dataset.records {
            let (app, id) = match record {
                SourceRecord::Application { app } => (app, app.id.as_str()),
                SourceRecord::Grant { app, grant } => (app, grant.id.as_str()),
                SourceRecord::TokenMetadata { app, token } => (app, token.id.as_str()),
                SourceRecord::SignIn { app, sign_in } => (app, sign_in.id.as_str()),
            };
            if !identifier(&app.id)
                || app.client_id.as_ref().is_some_and(|id| !identifier(id))
                || (app.client_id.is_none()
                    && (provider != OAuthProvider::Okta
                        || app.protocol.is_none_or(ApplicationProtocol::is_oauth)))
                || !identifier(id)
                || !ids.insert(id)
                || !bounded(&app.name, 256)
                || app.publisher.as_ref().is_some_and(|p| !bounded(p, 256))
                || app.domains.len() > 16
                || app
                    .domains
                    .iter()
                    .any(|domain| tally_core::Hostname::parse(domain).is_err())
            {
                return Err(invalid());
            }
            if (parent_application.is_some() && dataset.scope_id != app.id)
                || (provider == OAuthProvider::Entra
                    && [
                        app.id.as_str(),
                        app.client_id.as_deref().unwrap_or_default(),
                    ]
                    .iter()
                    .any(|id| uuid::Uuid::parse_str(id).map_or(true, |id| id.is_nil())))
                || (provider == OAuthProvider::Entra
                    && dataset.dataset.is_authentication()
                    && Some(dataset.scope_id.as_str()) != app.client_id.as_deref())
            {
                return Err(invalid());
            }
            let Some((signature, basis)) = identify(app) else {
                continue;
            };
            let app_key = if let Some(client_id) = &app.client_id {
                key(
                    config,
                    "oauth_application",
                    (provider, &collection.tenant_id, client_id),
                )?
            } else {
                key(
                    config,
                    "identity_application",
                    (provider, &collection.tenant_id, &app.id),
                )?
            };
            let entity_key = key(config, "oauth_entity", (&scope_key, id))?;
            let (evidence, at) = match record {
                SourceRecord::Application { .. }
                    if matches!(
                        dataset.dataset,
                        OAuthDataset::ApplicationRegistrations
                            | OAuthDataset::ServicePrincipals
                            | OAuthDataset::ClientApplications
                    ) =>
                {
                    (OAuthEvidence::Application, collection.observed_at)
                }
                SourceRecord::Grant { grant, .. }
                    if matches!(
                        dataset.dataset,
                        OAuthDataset::DelegatedGrants
                            | OAuthDataset::AppRoleAssignments
                            | OAuthDataset::UserGrants
                            | OAuthDataset::ApplicationGrants
                    ) =>
                {
                    if grant.resource_id.as_ref().is_some_and(|id| !identifier(id))
                        || (provider == OAuthProvider::Entra && grant.resource_id.is_none())
                        || grant.permissions.len() > 512
                        || grant.permissions.iter().any(|permission| {
                            !bounded(permission, 256) || permission.chars().any(char::is_whitespace)
                        })
                        || grant
                            .revoked_at
                            .is_some_and(|at| at > collection.observed_at)
                    {
                        return Err(invalid());
                    }
                    if dataset.dataset == OAuthDataset::AppRoleAssignments
                        && (grant.principal.kind != OAuthPrincipalKind::ServicePrincipal
                            || grant.principal.id != app.id)
                    {
                        return Err(invalid());
                    }
                    if dataset.dataset == OAuthDataset::DelegatedGrants
                        && grant.principal.kind == OAuthPrincipalKind::ServicePrincipal
                    {
                        return Err(invalid());
                    }
                    if dataset.dataset == OAuthDataset::UserGrants
                        && (grant.principal.kind != OAuthPrincipalKind::User
                            || grant.principal.id != dataset.scope_id)
                    {
                        return Err(invalid());
                    }
                    let mut permissions = grant.permissions.clone();
                    permissions.sort();
                    permissions.dedup();
                    (
                        OAuthEvidence::Grant(OAuthGrant {
                            source_id: grant.id.clone(),
                            principal: principal(&grant.principal, &collection, &app_key, config)?,
                            resource_id: grant.resource_id.clone(),
                            permissions,
                            revoked_at: grant.revoked_at,
                            reported_status: grant.reported_status,
                        }),
                        collection.observed_at,
                    )
                }
                SourceRecord::TokenMetadata { token, .. }
                    if dataset.dataset == OAuthDataset::RefreshTokens
                        && provider == OAuthProvider::Okta =>
                {
                    if !identifier(&token.issuer)
                        || token.permissions.len() > 512
                        || token
                            .permissions
                            .iter()
                            .any(|p| !bounded(p, 256) || p.chars().any(char::is_whitespace))
                        || token
                            .created_at
                            .is_some_and(|at| at > collection.observed_at)
                    {
                        return Err(invalid());
                    }
                    let mut permissions = token.permissions.clone();
                    permissions.sort();
                    permissions.dedup();
                    (
                        OAuthEvidence::TokenMetadata(OAuthTokenMetadata {
                            source_id: token.id.clone(),
                            principal: principal(&token.principal, &collection, &app_key, config)?,
                            issuer: token.issuer.clone(),
                            permissions,
                            created_at: token.created_at,
                            expires_at: token.expires_at,
                            reported_status: token.reported_status,
                        }),
                        collection.observed_at,
                    )
                }
                SourceRecord::SignIn { sign_in, .. } if dataset.dataset.is_authentication() => {
                    if sign_in.at < dataset.window_start.ok_or_else(invalid)?
                        || sign_in.at > dataset.window_end.ok_or_else(invalid)?
                        || sign_in
                            .resource_id
                            .as_ref()
                            .is_some_and(|id| !identifier(id))
                        || sign_in.principal.kind == OAuthPrincipalKind::Tenant
                        || (dataset.dataset == OAuthDataset::UserSignIns
                            && sign_in.principal.kind != OAuthPrincipalKind::User)
                    {
                        return Err(invalid());
                    }
                    (
                        OAuthEvidence::SignIn(OAuthSignIn {
                            source_id: sign_in.id.clone(),
                            principal: principal(
                                &sign_in.principal,
                                &collection,
                                &app_key,
                                config,
                            )?,
                            resource_id: sign_in.resource_id.clone(),
                            succeeded: sign_in.succeeded,
                            error_code: sign_in.error_code,
                        }),
                        sign_in.at,
                    )
                }
                _ => return Err(invalid()),
            };
            members.push(entity_key.clone());
            observations.push(observation(
                &collection,
                dataset,
                OAuthObservation {
                    parent_application: parent_application.clone(),
                    provider,
                    tenant_id: collection.tenant_id.clone(),
                    dataset: dataset.dataset,
                    scope_key: scope_key.clone(),
                    entity_key: Some(entity_key),
                    application_key: Some(app_key),
                    application: Some(OAuthApplication {
                        source_id: app.id.clone(),
                        client_id: app.client_id.clone(),
                        protocol: app.protocol,
                        name: app.name.clone(),
                        publisher: app.publisher.clone(),
                        enabled: app.enabled,
                        signature_id: signature.into(),
                        signature_version: signature_version().into(),
                        match_basis: basis.into(),
                    }),
                    evidence,
                },
                at,
                config,
            )?);
        }
        members.sort();
        observations.push(observation(
            &collection,
            dataset,
            OAuthObservation {
                parent_application,
                provider,
                tenant_id: collection.tenant_id.clone(),
                dataset: dataset.dataset,
                scope_key,
                entity_key: None,
                application_key: None,
                application: None,
                evidence: OAuthEvidence::Snapshot(OAuthSnapshot {
                    status: dataset.status,
                    entity_keys: members,
                    examined: dataset.examined,
                    signature_version: signature_version().into(),
                    window_start: dataset.window_start,
                    window_end: dataset.window_end,
                }),
            },
            collection.observed_at,
            config,
        )?);
    }
    let accepted = observations.len() as u64;
    Ok(VendorImportOutcome {
        batch: ObservationBatch::build(observations, config.checkpoint.clone())?,
        stats: VendorImportStats {
            records_read: read,
            accepted,
            ignored: 0,
            rejected: 0,
        },
        redaction: RedactionProof {
            connector_type: connector_type(provider).into(),
            pseudonymization: "hmac_sha256_installation_key_v1".into(),
            discarded_fields: vec![
                "tokens, credentials, arbitrary provider config, unrelated apps and users".into(),
            ],
            source_bytes_retained: false,
        },
    })
}

/// Canonical Okta org origin. Custom and government domains need a separately validated policy.
pub fn okta_origin(value: &str) -> Option<String> {
    let url = url::Url::parse(value).ok()?;
    let host = url.host_str()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || ![".okta.com", ".oktapreview.com", ".okta-emea.com"]
            .iter()
            .any(|suffix| {
                host.strip_suffix(suffix).is_some_and(|org| {
                    !org.is_empty()
                        && !org.contains('.')
                        && org.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            })
    {
        return None;
    }
    Some(url.origin().ascii_serialization())
}
pub fn valid_okta_configuration(
    origin: &str,
    client_id: &str,
    key_id: &str,
    private_key: &str,
) -> bool {
    okta_origin(origin).is_some()
        && [client_id, key_id]
            .iter()
            .all(|v| identifier(v) && v.len() <= 256)
        && private_key.len() <= 32768
        && ["PRIVATE KEY", "RSA PRIVATE KEY"].iter().any(|label| {
            private_key
                .trim()
                .starts_with(&format!("-----BEGIN {label}-----"))
                && private_key
                    .trim()
                    .ends_with(&format!("-----END {label}-----"))
        })
}
