//! `SaaS` installations, assigned seats and configured agent resources are not usage.
use crate::{
    IdentityObservation, SNAPSHOT_MAX_RUN_STEPS, SNAPSHOT_MAX_SCOPE_PAGES, SNAPSHOT_PAGE_SIZE,
    SnapshotCollectionStatus, SnapshotManifest, SnapshotRunStatus, snapshot_digest,
    valid_snapshot_chain, valid_snapshot_digest,
};
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SaasInventoryProvider {
    Teams,
    Slack,
    #[serde(rename = "github")]
    GitHub,
    AwsAgentCore,
    VertexAgentEngine,
    Generic,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SaasInventoryDataset {
    Applications,
    Seats,
    ManagedAgents,
    GroupTraversal,
    UserTraversal,
    CollectionProgress,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SaasInventoryScopeKind {
    Tenant,
    Group,
    User,
    Application,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SaasSubjectKind {
    User,
    Group,
    ServicePrincipal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SaasInventorySubject {
    pub kind: SaasSubjectKind,
    pub source_id: String,
    /// Explicit source association only; never copied into the observation's request actor.
    pub identity: Option<IdentityObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SaasInventoryApplication {
    pub source_id: String,
    pub name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub signature_id: String,
    pub signature_version: String,
    pub match_basis: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SaasResourceStatus {
    Installed,
    Assigned,
    Configured,
    Suspended,
    Disabled,
    Removed,
    // The provider reports that creating or updating the resource failed (for example an AWS
    // AgentCore runtime in CREATE_FAILED). It exists in configuration but does not run. A plain
    // comment keeps the generated schema a simple string enum.
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ManagedAgentKind {
    Agent,
    Assistant,
    Workflow,
    AgentRuntime,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SaasInventoryRecord {
    ApplicationInstallation {
        source_id: String,
        subject: Option<SaasInventorySubject>,
        application: SaasInventoryApplication,
        status: SaasResourceStatus,
        created_at: Option<DateTime<Utc>>,
        updated_at: Option<DateTime<Utc>>,
    },
    SeatAssignment {
        source_id: String,
        application: SaasInventoryApplication,
        subject: SaasInventorySubject,
        plan: Option<String>,
        status: SaasResourceStatus,
        assigned_at: Option<DateTime<Utc>>,
        /// A future cancellation is not a current removal or proof of use.
        pending_cancellation_date: Option<chrono::NaiveDate>,
    },
    ManagedAgent {
        source_id: String,
        name: String,
        application: SaasInventoryApplication,
        kind: ManagedAgentKind,
        status: SaasResourceStatus,
        configured_model: Option<String>,
        updated_at: Option<DateTime<Utc>>,
    },
}
impl SaasInventorySubject {
    pub fn is_valid(&self) -> bool {
        identifier(&self.source_id)
            && if self.kind == SaasSubjectKind::Group {
                self.identity.is_none()
            } else {
                self.identity.as_ref().is_some_and(|i| {
                    key(&i.subject_key)
                        && i.source_subject.as_deref() == Some(&self.source_id)
                        && i.source_subject_kind == Some(crate::IdentitySubjectKind::SourceUserId)
                        && i.authority == Some(crate::IdentityAuthority::SourceNative)
                        && i.directory_key.as_deref().is_none_or(key)
                        && i.application_key.is_none()
                        && optional_text(i.email.as_deref(), 320)
                        && optional_text(i.display_label.as_deref(), 256)
                })
            }
    }
}
impl SaasInventoryRecord {
    pub fn source_id(&self) -> &str {
        match self {
            Self::ApplicationInstallation { source_id, .. }
            | Self::SeatAssignment { source_id, .. }
            | Self::ManagedAgent { source_id, .. } => source_id,
        }
    }
    pub fn application(&self) -> &SaasInventoryApplication {
        match self {
            Self::ApplicationInstallation { application, .. }
            | Self::SeatAssignment { application, .. }
            | Self::ManagedAgent { application, .. } => application,
        }
    }
    pub fn status(&self) -> SaasResourceStatus {
        match self {
            Self::ApplicationInstallation { status, .. }
            | Self::SeatAssignment { status, .. }
            | Self::ManagedAgent { status, .. } => *status,
        }
    }
    pub fn dataset(&self) -> SaasInventoryDataset {
        match self {
            Self::ApplicationInstallation { .. } => SaasInventoryDataset::Applications,
            Self::SeatAssignment { .. } => SaasInventoryDataset::Seats,
            Self::ManagedAgent { .. } => SaasInventoryDataset::ManagedAgents,
        }
    }
    pub fn subject(&self) -> Option<&SaasInventorySubject> {
        match self {
            Self::SeatAssignment { subject, .. } => Some(subject),
            Self::ApplicationInstallation { subject, .. } => subject.as_ref(),
            Self::ManagedAgent { .. } => None,
        }
    }
    pub fn is_valid(&self) -> bool {
        let app = self.application();
        if !identifier(self.source_id())
            || !identifier(&app.source_id)
            || !text(&app.name, 256)
            || !text(&app.signature_id, 128)
            || !text(&app.signature_version, 128)
            || !text(&app.match_basis, 128)
            || !optional_text(app.publisher.as_deref(), 256)
            || !optional_text(app.version.as_deref(), 128)
            || self.subject().is_some_and(|subject| !subject.is_valid())
        {
            return false;
        }
        match self {
            Self::ApplicationInstallation {
                status,
                created_at,
                updated_at,
                ..
            } => {
                matches!(
                    status,
                    SaasResourceStatus::Installed
                        | SaasResourceStatus::Suspended
                        | SaasResourceStatus::Disabled
                        | SaasResourceStatus::Removed
                ) && created_at.zip(*updated_at).is_none_or(|(a, b)| a <= b)
            }
            Self::SeatAssignment { plan, status, .. } => {
                matches!(
                    status,
                    SaasResourceStatus::Assigned
                        | SaasResourceStatus::Suspended
                        | SaasResourceStatus::Disabled
                        | SaasResourceStatus::Removed
                ) && optional_text(plan.as_deref(), 128)
            }
            Self::ManagedAgent {
                status,
                configured_model,
                name,
                ..
            } => {
                matches!(
                    status,
                    SaasResourceStatus::Configured
                        | SaasResourceStatus::Suspended
                        | SaasResourceStatus::Disabled
                        | SaasResourceStatus::Removed
                        | SaasResourceStatus::Failed
                ) && text(name, 256)
                    && optional_text(configured_model.as_deref(), 256)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SaasSnapshotPage {
    pub page_number: u32,
    pub source_page_key: String,
    pub previous_digest: Option<String>,
    pub digest: String,
    pub final_page: bool,
    pub snapshot: SnapshotManifest,
}
impl SaasSnapshotPage {
    pub fn is_valid(&self) -> bool {
        valid_snapshot_digest(&self.source_page_key)
            && valid_snapshot_chain(
                self.page_number,
                self.previous_digest.as_deref(),
                &self.digest,
                SNAPSHOT_MAX_SCOPE_PAGES,
            )
            && (self.snapshot.status == SnapshotCollectionStatus::Complete
                || self.snapshot.entity_keys.is_empty())
            && self.snapshot.entity_keys.len() <= SNAPSHOT_PAGE_SIZE
            && self.snapshot.entity_keys.iter().all(|v| key(v))
            && self.snapshot.entity_keys.windows(2).all(|w| w[0] < w[1])
            && self.snapshot.examined as usize >= self.snapshot.entity_keys.len()
            && (self.final_page || self.snapshot.status == SnapshotCollectionStatus::Complete)
            && self.snapshot.window_start.is_none()
            && self.snapshot.window_end.is_none()
            && text(&self.snapshot.signature_version, 128)
    }
    /// # Errors
    /// Returns a serialization error for an invalid manifest.
    pub fn compute_digest(
        &self,
        scope: &str,
        records: &[(String, String)],
    ) -> Result<String, serde_json::Error> {
        let mut manifest = self.clone();
        manifest.digest.clear();
        snapshot_digest(&(scope, manifest, records))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SaasScopeTraversal {
    pub dataset: SaasInventoryDataset,
    pub scope_kind: SaasInventoryScopeKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SaasCollectionProgress {
    pub sequence: u32,
    pub previous_digest: Option<String>,
    pub digest: String,
    pub status: SnapshotRunStatus,
    pub scope_pages: u32,
    pub completed_traversals: Vec<SaasScopeTraversal>,
}
impl SaasCollectionProgress {
    pub fn is_valid(&self) -> bool {
        valid_snapshot_chain(
            self.sequence,
            self.previous_digest.as_deref(),
            &self.digest,
            SNAPSHOT_MAX_RUN_STEPS,
        ) && self.scope_pages <= 32
            && self.completed_traversals.len() <= 8
            && (self.completed_traversals.is_empty() || self.status == SnapshotRunStatus::Complete)
            && self.completed_traversals.iter().all(|t| {
                t.dataset == SaasInventoryDataset::Applications
                    && matches!(
                        t.scope_kind,
                        SaasInventoryScopeKind::Group | SaasInventoryScopeKind::User
                    )
            })
    }
    /// # Errors
    /// Returns a serialization error for an invalid manifest.
    pub fn compute_digest(&self, pages: &[(String, String)]) -> Result<String, serde_json::Error> {
        let mut manifest = self.clone();
        manifest.digest.clear();
        snapshot_digest(&(manifest, pages))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(
    tag = "type",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
#[allow(clippy::large_enum_variant)]
pub enum SaasInventoryEvidence {
    Record(SaasInventoryRecord),
    SnapshotPage(SaasSnapshotPage),
    CollectionProgress(SaasCollectionProgress),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SaasInventoryObservation {
    pub provider: SaasInventoryProvider,
    pub tenant_id: String,
    pub collection_run_id: Uuid,
    pub dataset: SaasInventoryDataset,
    pub scope_kind: SaasInventoryScopeKind,
    pub scope_id: String,
    pub scope_key: String,
    pub entity_key: Option<String>,
    pub application_key: Option<String>,
    pub evidence: SaasInventoryEvidence,
}
impl SaasInventoryObservation {
    pub fn is_valid(&self) -> bool {
        if self.collection_run_id.is_nil()
            || !identifier(&self.tenant_id)
            || !identifier(&self.scope_id)
            || !key(&self.scope_key)
            || !self.scope_supported()
        {
            return false;
        }
        match &self.evidence {
            SaasInventoryEvidence::Record(record) => {
                self.dataset == record.dataset()
                    && record.is_valid()
                    && match record {
                        SaasInventoryRecord::ApplicationInstallation { subject, .. } => match self
                            .scope_kind
                        {
                            SaasInventoryScopeKind::Group => subject.as_ref().is_some_and(|s| {
                                s.kind == SaasSubjectKind::Group && s.source_id == self.scope_id
                            }),
                            SaasInventoryScopeKind::User => subject.as_ref().is_some_and(|s| {
                                s.kind == SaasSubjectKind::User && s.source_id == self.scope_id
                            }),
                            _ => subject.is_none(),
                        },
                        _ => true,
                    }
                    && self.entity_key.as_deref().is_some_and(key)
                    && self.application_key.as_deref().is_some_and(key)
            }
            SaasInventoryEvidence::SnapshotPage(page) => {
                self.dataset != SaasInventoryDataset::CollectionProgress
                    && page.is_valid()
                    && self.entity_key.is_none()
                    && self.application_key.is_none()
            }
            SaasInventoryEvidence::CollectionProgress(progress) => {
                self.dataset == SaasInventoryDataset::CollectionProgress
                    && self.scope_kind == SaasInventoryScopeKind::Tenant
                    && progress.is_valid()
                    && (self.provider == SaasInventoryProvider::Teams
                        || progress.completed_traversals.is_empty())
                    && self.entity_key.is_none()
                    && self.application_key.is_none()
            }
        }
    }
    fn scope_supported(&self) -> bool {
        use SaasInventoryDataset as D;
        use SaasInventoryProvider as P;
        use SaasInventoryScopeKind as S;
        if self.dataset == D::CollectionProgress {
            return self.scope_kind == S::Tenant && self.scope_id == "tenant";
        }
        match self.provider {
            P::Teams => matches!(
                (self.dataset, self.scope_kind),
                (D::Applications, S::Group | S::User)
                    | (D::GroupTraversal | D::UserTraversal, S::Tenant)
            ),
            P::Slack => self.dataset == D::Applications && self.scope_kind == S::Tenant,
            P::GitHub => {
                matches!(self.dataset, D::Applications | D::Seats) && self.scope_kind == S::Tenant
            }
            P::AwsAgentCore | P::VertexAgentEngine => {
                self.dataset == D::ManagedAgents && self.scope_kind == S::Tenant
            }
            P::Generic => matches!(self.dataset, D::Applications | D::Seats | D::ManagedAgents),
        }
    }
    pub fn valid_for(&self, observation: &crate::Observation) -> bool {
        self.is_valid()
            && observation.kind == crate::ObservationKind::SaasInventory
            && observation.actor.is_empty()
            && observation.process.is_empty()
            && observation.agent.is_empty()
            && observation.network.is_empty()
            && observation.destination.is_empty()
            && observation.cloud.is_empty()
            && observation.workload.is_empty()
            && observation.outcome.is_empty()
            && observation.service.is_empty()
            && observation.saas.application_key == self.application_key
            && observation.saas.tenant_key.as_deref().is_some_and(key)
            && observation.saas.capability_state.is_none()
            && observation.saas.sanction_status.is_none()
            && observation.inventory
                == crate::InventoryObservation {
                    directory_tenant_key: observation.inventory.directory_tenant_key.clone(),
                    ..Default::default()
                }
            && if self.provider == SaasInventoryProvider::Teams {
                observation
                    .inventory
                    .directory_tenant_key
                    .as_deref()
                    .is_some_and(key)
            } else {
                observation.inventory.directory_tenant_key.is_none()
            }
            && observation.oauth.is_none()
            && observation.software.is_none()
            && observation.mcp.is_none()
    }
}
fn text(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}
fn optional_text(value: Option<&str>, max: usize) -> bool {
    value.is_none_or(|v| text(v, max))
}
fn identifier(value: &str) -> bool {
    text(value, 512)
        && !value.contains("://")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:/@+-=".contains(&b))
}
fn key(value: &str) -> bool {
    value.strip_prefix("p1_").is_some_and(valid_snapshot_digest)
}
