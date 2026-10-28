//! OAuth configuration and authentication evidence never imply AI inference or authorization.
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OAuthProvider {
    Entra,
    GoogleWorkspace,
    Okta,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OAuthDataset {
    CollectionProgress,
    PrincipalTraversal,
    ApplicationRegistrations,
    ServicePrincipals,
    ClientApplications,
    DelegatedGrants,
    AppRoleAssignments,
    UserGrants,
    ApplicationGrants,
    RefreshTokens,
    UserSignIns,
    ServicePrincipalSignIns,
}
impl OAuthDataset {
    pub const fn is_authentication(self) -> bool {
        matches!(self, Self::UserSignIns | Self::ServicePrincipalSignIns)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OAuthCollectionStatus {
    Complete,
    NotCollected,
    Unsupported,
    AccessDenied,
    Incomplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OAuthPrincipalKind {
    User,
    ServicePrincipal,
    Tenant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationProtocol {
    #[serde(rename = "oauth2")]
    OAuth2,
    OpenIdConnect,
    Saml11,
    Saml2,
    AutoLogin,
    BasicAuth,
    Bookmark,
    BrowserPlugin,
    SecurePasswordStore,
    WsFederation,
}
impl ApplicationProtocol {
    pub const fn is_oauth(self) -> bool {
        matches!(self, Self::OAuth2 | Self::OpenIdConnect)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OAuthReportedStatus {
    Active,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OAuthPrincipal {
    pub kind: OAuthPrincipalKind,
    pub source_id: String,
    /// Tenant-wide consent has no human identity. Grant subjects never become request actors.
    pub identity: Option<crate::IdentityObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OAuthApplication {
    pub source_id: String,
    pub client_id: Option<String>,
    pub protocol: Option<ApplicationProtocol>,
    pub name: String,
    pub publisher: Option<String>,
    pub enabled: Option<bool>,
    pub signature_id: String,
    pub signature_version: String,
    /// Identification from source metadata, not verification of application ownership.
    pub match_basis: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OAuthGrant {
    pub source_id: String,
    pub principal: OAuthPrincipal,
    pub resource_id: Option<String>,
    pub permissions: Vec<String>,
    /// Present only when the source explicitly reports revocation; absence is not revocation.
    pub revoked_at: Option<DateTime<Utc>>,
    pub reported_status: Option<OAuthReportedStatus>,
}

/// Refresh-token metadata is neither a credential value, consent grant nor authentication event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OAuthTokenMetadata {
    pub source_id: String,
    pub principal: OAuthPrincipal,
    pub issuer: String,
    pub permissions: Vec<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub reported_status: OAuthReportedStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OAuthSignIn {
    pub source_id: String,
    pub principal: OAuthPrincipal,
    pub resource_id: Option<String>,
    pub succeeded: bool,
    pub error_code: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OAuthSnapshot {
    pub status: OAuthCollectionStatus,
    pub entity_keys: Vec<String>,
    pub examined: u32,
    pub signature_version: String,
    /// Sign-in completeness is bounded by this source-time interval, not an inventory claim.
    pub window_start: Option<DateTime<Utc>>,
    pub window_end: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum OAuthEvidence {
    Application,
    Grant(OAuthGrant),
    TokenMetadata(OAuthTokenMetadata),
    SignIn(OAuthSignIn),
    Snapshot(OAuthSnapshot),
    SnapshotPage(crate::OAuthSnapshotPage),
    CollectionProgress(crate::OAuthCollectionProgress),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OAuthObservation {
    /// Absent only in retained observations produced before paged collection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection_run_id: Option<uuid::Uuid>,
    /// Parent application membership for scoped grant collections, including empty results.
    pub parent_application: Option<OAuthMembershipRef>,
    pub provider: OAuthProvider,
    pub tenant_id: String,
    pub dataset: OAuthDataset,
    /// Installation-HMAC provider/tenant/dataset collection scope.
    pub scope_key: String,
    pub entity_key: Option<String>,
    /// Installation-HMAC provider/tenant/client ID, or separately namespaced native app ID.
    /// Never derived from a name or domain.
    pub application_key: Option<String>,
    pub application: Option<OAuthApplication>,
    pub evidence: OAuthEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OAuthMembershipRef {
    pub scope_key: String,
    pub entity_key: String,
}

impl OAuthObservation {
    /// Enforce the metadata and evidence boundary for native and embedding ingestion alike.
    #[must_use]
    #[allow(clippy::too_many_lines)] // One evidence boundary, with independent typed variants.
    pub fn is_valid(&self) -> bool {
        fn text(value: &str, max: usize) -> bool {
            !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
        }
        fn key(value: &str) -> bool {
            value.strip_prefix("p1_").is_some_and(|value| {
                value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
            })
        }
        fn principal(value: &OAuthPrincipal) -> bool {
            text(&value.source_id, 512)
                && if value.kind == OAuthPrincipalKind::Tenant {
                    value.identity.is_none()
                } else {
                    value.identity.as_ref().is_some_and(|i| {
                        i.source_subject.as_deref() == Some(value.source_id.as_str())
                            && text(&i.subject_key, 256)
                    })
                }
        }
        if !text(&self.tenant_id, 512)
            || !key(&self.scope_key)
            || self
                .parent_application
                .as_ref()
                .is_some_and(|p| !key(&p.scope_key) || !key(&p.entity_key))
        {
            return false;
        }
        let application_valid = self.application.as_ref().is_some_and(|a| {
            text(&a.source_id, 512)
                && a.client_id.as_ref().is_none_or(|id| text(id, 512))
                && (a.client_id.is_none() || a.protocol.is_none_or(ApplicationProtocol::is_oauth))
                && (a.client_id.is_some()
                    || (self.provider == OAuthProvider::Okta
                        && a.protocol.is_some_and(|p| !p.is_oauth())))
                && text(&a.name, 256)
                && a.publisher.as_ref().is_none_or(|p| text(p, 256))
                && text(&a.signature_id, 128)
                && text(&a.signature_version, 128)
                && matches!(
                    a.match_basis.as_str(),
                    "source_reported_name" | "source_reported_domain"
                )
        }) && self.entity_key.as_deref().is_some_and(key)
            && self.application_key.as_deref().is_some_and(key);
        match &self.evidence {
            OAuthEvidence::Application => {
                application_valid
                    && matches!(
                        self.dataset,
                        OAuthDataset::ApplicationRegistrations
                            | OAuthDataset::ServicePrincipals
                            | OAuthDataset::ClientApplications
                    )
            }
            OAuthEvidence::Grant(grant) => {
                application_valid
                    && self.application.as_ref().is_some_and(|a| {
                        a.client_id.is_some()
                            && a.protocol.is_none_or(ApplicationProtocol::is_oauth)
                    })
                    && matches!(
                        self.dataset,
                        OAuthDataset::DelegatedGrants
                            | OAuthDataset::AppRoleAssignments
                            | OAuthDataset::UserGrants
                            | OAuthDataset::ApplicationGrants
                    )
                    && text(&grant.source_id, 512)
                    && grant.resource_id.as_ref().is_none_or(|id| text(id, 512))
                    && (self.provider != OAuthProvider::Entra || grant.resource_id.is_some())
                    && principal(&grant.principal)
                    && grant.permissions.len() <= 512
                    && grant
                        .permissions
                        .iter()
                        .all(|p| text(p, 256) && !p.chars().any(char::is_whitespace))
            }
            OAuthEvidence::TokenMetadata(token) => {
                application_valid
                    && self.provider == OAuthProvider::Okta
                    && self.dataset == OAuthDataset::RefreshTokens
                    && self.application.as_ref().is_some_and(|a| {
                        a.client_id.is_some()
                            && a.protocol.is_none_or(ApplicationProtocol::is_oauth)
                    })
                    && text(&token.source_id, 512)
                    && text(&token.issuer, 512)
                    && token.principal.kind == OAuthPrincipalKind::User
                    && principal(&token.principal)
                    && token.permissions.len() <= 512
                    && token
                        .permissions
                        .iter()
                        .all(|p| text(p, 256) && !p.chars().any(char::is_whitespace))
                    && !matches!((token.created_at,token.expires_at),(Some(created),Some(expires)) if expires<created)
            }
            OAuthEvidence::SignIn(sign_in) => {
                application_valid
                    && self.application.as_ref().is_some_and(|a| {
                        a.client_id.is_some()
                            && a.protocol.is_none_or(ApplicationProtocol::is_oauth)
                    })
                    && self.dataset.is_authentication()
                    && text(&sign_in.source_id, 512)
                    && principal(&sign_in.principal)
                    && sign_in.principal.kind != OAuthPrincipalKind::Tenant
                    && sign_in.resource_id.as_ref().is_none_or(|id| text(id, 512))
            }
            OAuthEvidence::CollectionProgress(progress) => {
                self.dataset == OAuthDataset::CollectionProgress
                    && self.collection_run_id == Some(progress.run_id)
                    && self.application.is_none()
                    && self.application_key.is_none()
                    && self.entity_key.is_none()
                    && self.parent_application.is_none()
                    && progress.is_valid()
            }
            OAuthEvidence::Snapshot(_) | OAuthEvidence::SnapshotPage(_) => {
                let snapshot = match &self.evidence {
                    OAuthEvidence::Snapshot(snapshot) => snapshot,
                    OAuthEvidence::SnapshotPage(page) => {
                        if self.collection_run_id != Some(page.run_id) || !page.is_valid() {
                            return false;
                        }
                        &page.snapshot
                    }
                    _ => unreachable!(),
                };
                self.application.is_none()
                    && self.application_key.is_none()
                    && self.entity_key.is_none()
                    && snapshot.entity_keys.len() <= 10000
                    && snapshot.entity_keys.len() <= snapshot.examined as usize
                    && snapshot.entity_keys.iter().all(|k| key(k))
                    && snapshot.entity_keys.windows(2).all(|w| w[0] < w[1])
                    && (snapshot.status == OAuthCollectionStatus::Complete
                        || snapshot.entity_keys.is_empty())
                    && text(&snapshot.signature_version, 128)
                    && if self.dataset.is_authentication() {
                        matches!((snapshot.window_start,snapshot.window_end),(Some(start),Some(end)) if start<end && end-start<=chrono::Duration::days(7))
                    } else {
                        snapshot.window_start.is_none() && snapshot.window_end.is_none()
                    }
            }
        }
    }
}

impl OAuthObservation {
    /// Configuration and authentication cannot masquerade as inference, process or MCP evidence.
    #[must_use]
    pub fn valid_for(&self, observation: &crate::Observation) -> bool {
        let consistent = match &self.evidence {
            OAuthEvidence::SignIn(sign_in) => {
                observation.kind == crate::ObservationKind::OAuthSignIn
                    && observation.actor.identity == sign_in.principal.identity
            }
            _ => {
                observation.kind == crate::ObservationKind::OAuthInventory
                    && observation.actor.identity.is_none()
            }
        };
        self.is_valid()
            && consistent
            && !observation.service.ai_request
            && observation.service.declared_model_id.is_none()
            && observation.agent.key.is_none()
            && observation.mcp.is_none()
            && observation.software.is_none()
    }
}
