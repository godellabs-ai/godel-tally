//! Typed `SaaS` metadata projections. Vendor acquisition uses the existing leased job pipeline.
use crate::{
    ConnectorDescriptor, ConnectorTransport, ObservationBatch, RedactionProof, ReplayCapability,
    VendorImportConfig, VendorImportError, VendorImportOutcome, VendorImportStats,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use tally_core::{
    ConnectorRef, DigestAlgorithm, EvidenceReceipt, IdentityAuthority, IdentityObservation,
    IdentitySubjectKind, ManagedAgentKind, Observation, ObservationKind, SNAPSHOT_PAGE_SIZE,
    SaasCollectionProgress, SaasInventoryApplication, SaasInventoryDataset as Dataset,
    SaasInventoryEvidence as Evidence, SaasInventoryObservation, SaasInventoryProvider as Provider,
    SaasInventoryRecord, SaasInventoryScopeKind as ScopeKind, SaasInventorySubject,
    SaasResourceStatus, SaasScopeTraversal, SaasSnapshotPage, SaasSubjectKind,
    SnapshotCollectionStatus as Status, SnapshotManifest, SnapshotRunStatus, snapshot_digest,
};
use uuid::Uuid;

/// GitHub.com organization login used only to address the API; the numeric ID scopes evidence.
#[must_use]
pub fn valid_github_organization(value: &str) -> bool {
    (1..=39).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
        && !value.contains("--")
}
pub fn valid_aws_account(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(|b| b.is_ascii_digit())
}
/// Numeric project identity avoids treating a project label as a stable resource namespace.
pub fn valid_vertex_project(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 20
        && !value.starts_with('0')
        && value.bytes().all(|b| b.is_ascii_digit())
}
pub fn valid_vertex_region(value: &str) -> bool {
    let Some((continent, location)) = value.split_once('-') else {
        return false;
    };
    matches!(
        continent,
        "us" | "europe" | "asia" | "australia" | "northamerica" | "southamerica" | "africa" | "me"
    ) && !location.is_empty()
        && location.len() <= 20
        && location.as_bytes()[0].is_ascii_lowercase()
        && location
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && location.as_bytes().last().is_some_and(u8::is_ascii_digit)
}
pub fn valid_vertex_resource(value: &str, project: &str, region: &str) -> bool {
    valid_vertex_project(project)
        && valid_vertex_region(region)
        && value
            .strip_prefix(&format!(
                "projects/{project}/locations/{region}/reasoningEngines/"
            ))
            .is_some_and(|id| {
                !id.is_empty()
                    && id.len() <= 128
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            })
}
/// Service-account keys use Google's token endpoint; arbitrary credential endpoints are rejected.
pub fn valid_vertex_service_account(value: &str) -> bool {
    value.len() <= 65_536
        && serde_json::from_str::<serde_json::Value>(value).is_ok_and(|v| {
            v["type"] == "service_account"
                && v["token_uri"] == "https://oauth2.googleapis.com/token"
                && v["client_email"].as_str().is_some_and(|email| {
                    email.ends_with(".iam.gserviceaccount.com")
                        && email.contains('@')
                        && email.len() <= 320
                        && !email.chars().any(char::is_whitespace)
                })
                && v["private_key"].as_str().is_some_and(|key| {
                    key.trim_end().ends_with("-----END PRIVATE KEY-----")
                        && key.starts_with("-----BEGIN PRIVATE KEY-----\n")
                })
                && v["project_id"].as_str().is_some_and(|p| {
                    !p.is_empty()
                        && p.len() <= 128
                        && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        })
}
fn valid_vertex_record(record: &SourceRecord, project: &str, scope: &str) -> bool {
    let Some(region) = scope.strip_prefix("reasoning-engines:") else {
        return false;
    };
    matches!(record, SourceRecord::ManagedAgent { id, app, kind: ManagedAgentKind::AgentRuntime, status: SaasResourceStatus::Configured, configured_model: None, .. }
        if valid_vertex_resource(id, project, region) && app.id == "google_vertex_agent_engine" && app.name == "Google Vertex AI Agent Engine"
        && app.publisher.is_none() && app.version.is_none() && app.domains.is_empty())
}
/// Commercial AWS partition only; service availability remains region-dependent.
pub fn valid_agentcore_region(value: &str) -> bool {
    let parts: Vec<_> = value.split('-').collect();
    parts.len() == 3
        && matches!(
            parts[0],
            "us" | "eu" | "ap" | "ca" | "sa" | "af" | "me" | "il" | "mx"
        )
        && matches!(
            parts[1],
            "east"
                | "west"
                | "north"
                | "south"
                | "central"
                | "northeast"
                | "southeast"
                | "northwest"
                | "southwest"
        )
        && parts[2].len() == 1
        && parts[2].as_bytes()[0].is_ascii_digit()
        && parts[2] != "0"
}
pub fn valid_agentcore_arn(arn: &str, account: &str, region: &str) -> bool {
    if !valid_aws_account(account) || !valid_agentcore_region(region) {
        return false;
    }
    let Some(id) = arn.strip_prefix(&format!(
        "arn:aws:bedrock-agentcore:{region}:{account}:runtime/"
    )) else {
        return false;
    };
    let Some((name, suffix)) = id.rsplit_once('-') else {
        return false;
    };
    !name.is_empty()
        && name.len() <= 48
        && name.as_bytes()[0].is_ascii_alphabetic()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && suffix.len() == 10
        && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
}
fn valid_agentcore_record(record: &SourceRecord, account: &str, scope: &str) -> bool {
    let Some(region) = scope.strip_prefix("runtimes:") else {
        return false;
    };
    matches!(record, SourceRecord::ManagedAgent { id, app, kind: ManagedAgentKind::AgentRuntime, status: SaasResourceStatus::Configured | SaasResourceStatus::Failed, configured_model: None, .. }
        if valid_agentcore_arn(id, account, region) && app.id == "amazon_bedrock_agentcore" && app.name == "Amazon Bedrock AgentCore"
        && app.publisher.is_none() && app.version.is_none() && app.domains.is_empty())
}
pub const fn connector_type(provider: Provider) -> &'static str {
    match provider {
        Provider::Teams => "teams_inventory_v1",
        Provider::Slack => "slack_inventory_v1",
        Provider::GitHub => "github_inventory_v1",
        Provider::AwsAgentCore => "aws_agentcore_inventory_v1",
        Provider::VertexAgentEngine => "vertex_agent_inventory_v1",
        Provider::Generic => "generic_saas_inventory_v1",
    }
}
pub fn descriptor(provider: Provider) -> ConnectorDescriptor {
    let (name, permission) = match provider {
        Provider::Teams => (
            "Microsoft Teams app inventory",
            "Microsoft Graph global cloud: Team.ReadBasic.All and TeamsAppInstallation.ReadForTeam.All; optional personal apps require User.Read.All and TeamsAppInstallation.ReadForUser.All",
        ),
        Provider::GitHub => (
            "GitHub Apps and Copilot seats",
            "Organization owner context; fine-grained Administration (read) for installations, GitHub Copilot Business (read) or Administration (read) for seats",
        ),
        Provider::Slack => (
            "Slack installed-app inventory export",
            "Authorized installed-app export projected into the documented metadata contract; an approved-app list is not an installation snapshot",
        ),
        Provider::VertexAgentEngine => (
            "Google Vertex Agent Engine runtimes",
            "aiplatform.reasoningEngines.list in one numeric Google Cloud project and region; collector application default credentials or encrypted service-account key",
        ),
        Provider::AwsAgentCore => (
            "AWS AgentCore runtime inventory",
            "bedrock-agentcore:ListAgentRuntimes in one commercial AWS account/region; STS GetCallerIdentity verifies the account; collector IAM credentials or encrypted access keys",
        ),
        Provider::Generic => (
            "SaaS inventory metadata",
            "Authorized source metadata export; explicit collection scope and completion status required",
        ),
    };
    ConnectorDescriptor { connector_type:connector_type(provider).into(), display_name:name.into(), implementation_version:env!("CARGO_PKG_VERSION").into(), source_vendor:format!("{provider:?}"),source_product:"Application installations, seat assignments and managed-agent resources".into(),record_variants:vec!["paged_saas_inventory_v1".into()],transport:if matches!(provider,Provider::Teams|Provider::GitHub|Provider::AwsAgentCore|Provider::VertexAgentEngine){ConnectorTransport::Pull}else{ConnectorTransport::Push},required_permissions:vec![permission.into()],requested_fields:vec!["native tenant/scope/resource IDs, application metadata, explicit assignments, source status and timestamps".into()],prohibited_fields:vec!["messages, repository contents, workflow source, credentials, tokens, prompts and usage inferred from assignment".into()],cursor_semantics:"Bounded chained scope pages; only complete scopes publish current membership; partial/denied acquisition preserves prior inventory".into(),replay_capability:ReplayCapability::DurableCursor,health_capabilities:vec!["scope completion/failure, source freshness and run progress".into()],coverage_capabilities:vec!["installation, assignment or configuration; never inference or MCP invocation".into()],privacy_contract:"Retain only typed AI-relevant metadata. Assigned subjects are associations, not request actors. Native IDs are scoped by provider/tenant/source; unknown application names do not establish AI usage.".into() }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceApplication {
    pub id: String,
    pub name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSubject {
    pub kind: SaasSubjectKind,
    pub id: String,
    pub email: Option<String>,
    pub label: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SourceRecord {
    ApplicationInstallation {
        id: String,
        app: SourceApplication,
        subject: Option<SourceSubject>,
        status: SaasResourceStatus,
        created_at: Option<DateTime<Utc>>,
        updated_at: Option<DateTime<Utc>>,
    },
    SeatAssignment {
        id: String,
        app: SourceApplication,
        subject: SourceSubject,
        plan: Option<String>,
        status: SaasResourceStatus,
        assigned_at: Option<DateTime<Utc>>,
        pending_cancellation_date: Option<chrono::NaiveDate>,
    },
    ManagedAgent {
        id: String,
        name: String,
        app: SourceApplication,
        kind: ManagedAgentKind,
        status: SaasResourceStatus,
        configured_model: Option<String>,
        updated_at: Option<DateTime<Utc>>,
    },
}
impl SourceRecord {
    pub const fn dataset(&self) -> Dataset {
        match self {
            Self::ApplicationInstallation { .. } => Dataset::Applications,
            Self::SeatAssignment { .. } => Dataset::Seats,
            Self::ManagedAgent { .. } => Dataset::ManagedAgents,
        }
    }
    pub fn app(&self) -> &SourceApplication {
        match self {
            Self::ApplicationInstallation { app, .. }
            | Self::SeatAssignment { app, .. }
            | Self::ManagedAgent { app, .. } => app,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopePage {
    pub dataset: Dataset,
    pub scope_kind: ScopeKind,
    pub scope_id: String,
    pub page_number: u32,
    pub previous_digest: Option<String>,
    pub source_page_key: String,
    pub final_page: bool,
    pub status: Status,
    pub examined: u32,
    pub records: Vec<SourceRecord>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagedCollection {
    pub provider: Provider,
    pub tenant_id: String,
    pub observed_at: DateTime<Utc>,
    pub run_id: Uuid,
    pub sequence: u32,
    pub previous_digest: Option<String>,
    pub status: SnapshotRunStatus,
    pub pages: Vec<ScopePage>,
    pub completed_traversals: Vec<SaasScopeTraversal>,
}
fn invalid() -> VendorImportError {
    VendorImportError::InvalidField {
        row: 1,
        field: "saas_inventory",
    }
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && !value.contains("://")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:/@+-=".contains(&b))
}
fn text(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}
fn optional_text(value: Option<&str>, max: usize) -> bool {
    value.is_none_or(|v| text(v, max))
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
fn tenant_namespace(
    config: &VendorImportConfig,
    provider: Provider,
    tenant: &str,
) -> serde_json::Value {
    // Generic exporters have no shared identity authority merely because their strings match.
    serde_json::json!([
        provider,
        tenant,
        if provider == Provider::Generic {
            Some(config.connector_instance_id)
        } else {
            None
        }
    ])
}
/// # Errors
/// Returns a serialization error when forming scoped metadata keys.
pub fn scope_key(
    config: &VendorImportConfig,
    provider: Provider,
    tenant: &str,
    dataset: Dataset,
    kind: ScopeKind,
    scope: &str,
) -> Result<String, VendorImportError> {
    key(
        config,
        "saas_inventory_scope",
        (
            tenant_namespace(config, provider, tenant),
            dataset,
            kind,
            scope,
        ),
    )
}
pub fn signature_version() -> &'static str {
    crate::oauth::signature_version()
}
/// Reuse the versioned application name/domain matcher, including Gate's boundary-domain logic.
pub fn identify(app: &SourceApplication) -> Option<(&'static str, &'static str)> {
    crate::oauth::identify(&crate::oauth::SourceApplication {
        id: app.id.clone(),
        client_id: None,
        protocol: None,
        name: app.name.clone(),
        publisher: app.publisher.clone(),
        enabled: None,
        domains: app.domains.clone(),
    })
}
fn application(
    app: &SourceApplication,
) -> Result<Option<SaasInventoryApplication>, VendorImportError> {
    if !identifier(&app.id)
        || !text(&app.name, 256)
        || !optional_text(app.publisher.as_deref(), 256)
        || !optional_text(app.version.as_deref(), 128)
        || app.domains.len() > 32
        || app
            .domains
            .iter()
            .any(|d| tally_core::Hostname::parse(d).is_err())
    {
        return Err(invalid());
    }
    Ok(identify(app).map(|(id, basis)| SaasInventoryApplication {
        source_id: app.id.clone(),
        name: app.name.clone(),
        publisher: app.publisher.clone(),
        version: app.version.clone(),
        signature_id: id.into(),
        signature_version: signature_version().into(),
        match_basis: basis.into(),
    }))
}
fn subject(
    source: &SourceSubject,
    page: &PagedCollection,
    config: &VendorImportConfig,
) -> Result<SaasInventorySubject, VendorImportError> {
    if !identifier(&source.id)
        || !optional_text(source.label.as_deref(), 256)
        || (source.kind == SaasSubjectKind::Group && source.email.is_some())
    {
        return Err(invalid());
    }
    let email = source
        .email
        .as_deref()
        .map(|v| crate::oauth::principal_email(v).ok_or_else(invalid))
        .transpose()?;
    let id = if page.provider == Provider::Teams {
        let id = Uuid::parse_str(&source.id).map_err(|_| invalid())?;
        if id.is_nil() {
            return Err(invalid());
        }
        id.to_string()
    } else {
        source.id.clone()
    };
    Ok(SaasInventorySubject {
        kind: source.kind,
        source_id: id.clone(),
        identity: if source.kind == SaasSubjectKind::Group {
            None
        } else {
            Some(IdentityObservation {
                subject_key: key(
                    config,
                    "saas_inventory_subject",
                    (
                        tenant_namespace(config, page.provider, &page.tenant_id),
                        source.kind,
                        &id,
                    ),
                )?,
                email,
                source_subject: Some(id.clone()),
                source_subject_kind: Some(IdentitySubjectKind::SourceUserId),
                authority: Some(IdentityAuthority::SourceNative),
                directory_key: (page.provider == Provider::Teams).then(|| {
                    config
                        .pseudonymization_key
                        .pseudonym_exact("entra_object", &id)
                }),
                application_key: None,
                display_label: source.label.clone(),
            })
        },
    })
}
fn project(
    record: &SourceRecord,
    page: &PagedCollection,
    config: &VendorImportConfig,
) -> Result<Option<SaasInventoryRecord>, VendorImportError> {
    let Some(application) = application(record.app())? else {
        return Ok(None);
    };
    let record = match record {
        SourceRecord::ApplicationInstallation {
            id,
            subject: owner,
            status,
            created_at,
            updated_at,
            ..
        } => SaasInventoryRecord::ApplicationInstallation {
            source_id: id.clone(),
            application,
            subject: owner
                .as_ref()
                .map(|s| subject(s, page, config))
                .transpose()?,
            status: *status,
            created_at: *created_at,
            updated_at: *updated_at,
        },
        SourceRecord::SeatAssignment {
            id,
            subject: assigned,
            plan,
            status,
            assigned_at,
            pending_cancellation_date,
            ..
        } => SaasInventoryRecord::SeatAssignment {
            source_id: id.clone(),
            application,
            subject: subject(assigned, page, config)?,
            plan: plan.clone(),
            status: *status,
            assigned_at: *assigned_at,
            pending_cancellation_date: *pending_cancellation_date,
        },
        SourceRecord::ManagedAgent {
            id,
            name,
            kind,
            status,
            configured_model,
            updated_at,
            ..
        } => SaasInventoryRecord::ManagedAgent {
            source_id: id.clone(),
            name: name.clone(),
            application,
            kind: *kind,
            status: *status,
            configured_model: configured_model.clone(),
            updated_at: *updated_at,
        },
    };
    if !record.is_valid() {
        return Err(invalid());
    }
    Ok(Some(record))
}
fn observation(
    payload: SaasInventoryObservation,
    page: &PagedCollection,
    config: &VendorImportConfig,
) -> Result<Observation, VendorImportError> {
    let digest = snapshot_digest(&(page.observed_at, &payload))
        .map_err(|_| VendorImportError::Serialization)?;
    let mut o = Observation::new(
        config.installation_id,
        page.observed_at,
        ConnectorRef {
            instance_id: config.connector_instance_id,
            connector_type: connector_type(page.provider).into(),
            implementation_version: config.implementation_version.clone(),
            source_lineage_id: config.source_lineage_id.clone(),
        },
        ObservationKind::SaasInventory,
        EvidenceReceipt::RecordDigest {
            algorithm: DigestAlgorithm::Sha256,
            digest: digest.clone(),
        },
    );
    o.observation_id = Uuid::new_v5(&config.connector_instance_id, digest.as_bytes());
    o.received_at = config.received_at;
    o.saas.tenant_key = Some(key(
        config,
        "saas_inventory_tenant",
        tenant_namespace(config, page.provider, &page.tenant_id),
    )?);
    o.saas.application_key.clone_from(&payload.application_key);
    if page.provider == Provider::Teams {
        o.inventory.directory_tenant_key = Some(
            config
                .pseudonymization_key
                .pseudonym_exact("entra_tenant", &page.tenant_id),
        );
    }
    if !payload.valid_for(&o) {
        return Err(invalid());
    }
    o.saas_inventory = Some(payload);
    Ok(o)
}
/// Project an immutable bounded step. The store validates its chain before publishing membership.
/// # Errors
/// Rejects invalid source metadata, mixed datasets, duplicate membership or oversized pages.
#[allow(clippy::too_many_lines)]
pub fn import_json(
    input: &[u8],
    provider: Provider,
    config: &VendorImportConfig,
) -> Result<VendorImportOutcome, VendorImportError> {
    if input.len() > crate::MAX_IMPORT_BYTES {
        return Err(VendorImportError::ImportTooLarge(input.len()));
    }
    let mut page: PagedCollection =
        serde_json::from_slice(input).map_err(|_| VendorImportError::MalformedRecord { row: 1 })?;
    if page.provider != provider
        || !identifier(&page.tenant_id)
        || page.run_id.is_nil()
        || page.pages.len() > 32
        || page.observed_at > config.received_at + Duration::minutes(5)
    {
        return Err(invalid());
    }
    if provider == Provider::Teams {
        let id = Uuid::parse_str(&page.tenant_id).map_err(|_| invalid())?;
        if id.is_nil() {
            return Err(invalid());
        }
        page.tenant_id = id.to_string();
    }
    if provider == Provider::GitHub
        && page
            .tenant_id
            .parse::<u64>()
            .map_or(true, |id| id == 0 || id.to_string() != page.tenant_id)
    {
        return Err(invalid());
    }
    if provider == Provider::AwsAgentCore && !valid_aws_account(&page.tenant_id) {
        return Err(invalid());
    }
    if provider == Provider::VertexAgentEngine && !valid_vertex_project(&page.tenant_id) {
        return Err(invalid());
    }
    let mut observations = Vec::new();
    let mut manifests = Vec::new();
    let mut scopes = BTreeSet::new();
    let mut examined = 0_u64;
    for source in &page.pages {
        if provider == Provider::VertexAgentEngine
            && !source
                .scope_id
                .strip_prefix("reasoning-engines:")
                .is_some_and(valid_vertex_region)
        {
            return Err(invalid());
        }
        if provider == Provider::AwsAgentCore
            && !source
                .scope_id
                .strip_prefix("runtimes:")
                .is_some_and(valid_agentcore_region)
        {
            return Err(invalid());
        }
        if !identifier(&source.scope_id)
            || source.dataset == Dataset::CollectionProgress
            || source.records.len() > SNAPSHOT_PAGE_SIZE
            || (source.examined as usize) < source.records.len()
            || (source.status != Status::Complete && !source.records.is_empty())
            || (!source.final_page && source.status != Status::Complete)
            || (matches!(
                source.dataset,
                Dataset::GroupTraversal | Dataset::UserTraversal
            ) && (!source.records.is_empty() || source.scope_kind != ScopeKind::Tenant))
        {
            return Err(invalid());
        }
        let scope = scope_key(
            config,
            provider,
            &page.tenant_id,
            source.dataset,
            source.scope_kind,
            &source.scope_id,
        )?;
        if !scopes.insert(scope.clone()) {
            return Err(invalid());
        }
        examined += u64::from(source.examined);
        let mut members = Vec::new();
        let mut seen = BTreeSet::new();
        for record in &source.records {
            if provider == Provider::VertexAgentEngine
                && !valid_vertex_record(record, &page.tenant_id, &source.scope_id)
            {
                return Err(invalid());
            }
            if record.dataset() != source.dataset {
                return Err(invalid());
            }
            if provider == Provider::AwsAgentCore
                && !valid_agentcore_record(record, &page.tenant_id, &source.scope_id)
            {
                return Err(invalid());
            }
            let Some(record) = project(record, &page, config)? else {
                continue;
            };
            if record.dataset() != source.dataset {
                return Err(invalid());
            }
            if let SaasInventoryRecord::ApplicationInstallation {
                subject: Some(subject),
                ..
            } = &record
                && ((source.scope_kind != ScopeKind::User && source.scope_kind != ScopeKind::Group)
                    || subject.source_id != source.scope_id
                    || (source.scope_kind == ScopeKind::User
                        && subject.kind != SaasSubjectKind::User)
                    || (source.scope_kind == ScopeKind::Group
                        && subject.kind != SaasSubjectKind::Group))
            {
                return Err(invalid());
            }
            let entity = key(
                config,
                "saas_inventory_entity",
                (&scope, record.source_id()),
            )?;
            if !seen.insert(entity.clone()) {
                return Err(invalid());
            }
            let app_key = key(
                config,
                "saas_inventory_application",
                (
                    tenant_namespace(config, provider, &page.tenant_id),
                    &record.application().source_id,
                ),
            )?;
            let payload = SaasInventoryObservation {
                provider,
                tenant_id: page.tenant_id.clone(),
                collection_run_id: page.run_id,
                dataset: source.dataset,
                scope_kind: source.scope_kind,
                scope_id: source.scope_id.clone(),
                scope_key: scope.clone(),
                entity_key: Some(entity.clone()),
                application_key: Some(app_key),
                evidence: Evidence::Record(record),
            };
            members.push((
                entity,
                snapshot_digest(&(page.observed_at, &payload))
                    .map_err(|_| VendorImportError::Serialization)?,
            ));
            observations.push(observation(payload, &page, config)?);
        }
        members.sort();
        let mut snapshot = SaasSnapshotPage {
            page_number: source.page_number,
            source_page_key: source.source_page_key.clone(),
            previous_digest: source.previous_digest.clone(),
            digest: String::new(),
            final_page: source.final_page,
            snapshot: SnapshotManifest {
                status: source.status,
                entity_keys: members.iter().map(|(k, _)| k.clone()).collect(),
                examined: source.examined,
                signature_version: signature_version().into(),
                window_start: None,
                window_end: None,
            },
        };
        snapshot.digest = snapshot
            .compute_digest(&scope, &members)
            .map_err(|_| VendorImportError::Serialization)?;
        manifests.push((scope.clone(), snapshot.digest.clone()));
        observations.push(observation(
            SaasInventoryObservation {
                provider,
                tenant_id: page.tenant_id.clone(),
                collection_run_id: page.run_id,
                dataset: source.dataset,
                scope_kind: source.scope_kind,
                scope_id: source.scope_id.clone(),
                scope_key: scope,
                entity_key: None,
                application_key: None,
                evidence: Evidence::SnapshotPage(snapshot),
            },
            &page,
            config,
        )?);
    }
    manifests.sort();
    let mut progress = SaasCollectionProgress {
        sequence: page.sequence,
        previous_digest: page.previous_digest.clone(),
        digest: String::new(),
        status: page.status,
        scope_pages: u32::try_from(page.pages.len()).map_err(|_| invalid())?,
        completed_traversals: page.completed_traversals.clone(),
    };
    progress.digest = progress
        .compute_digest(&manifests)
        .map_err(|_| VendorImportError::Serialization)?;
    observations.push(observation(
        SaasInventoryObservation {
            provider,
            tenant_id: page.tenant_id.clone(),
            collection_run_id: page.run_id,
            dataset: Dataset::CollectionProgress,
            scope_kind: ScopeKind::Tenant,
            scope_id: "tenant".into(),
            scope_key: scope_key(
                config,
                provider,
                &page.tenant_id,
                Dataset::CollectionProgress,
                ScopeKind::Tenant,
                "tenant",
            )?,
            entity_key: None,
            application_key: None,
            evidence: Evidence::CollectionProgress(progress),
        },
        &page,
        config,
    )?);
    let accepted = observations.len() as u64;
    let matched = observations
        .iter()
        .filter(|o| {
            o.saas_inventory
                .as_ref()
                .is_some_and(|p| p.entity_key.is_some())
        })
        .count() as u64;
    Ok(VendorImportOutcome {batch:ObservationBatch::build(observations,config.checkpoint.clone())?,stats:VendorImportStats {records_read:examined,accepted,ignored:examined.saturating_sub(matched),rejected:0},redaction:RedactionProof {connector_type:connector_type(provider).into(),pseudonymization:"hmac_sha256_installation_key_v1".into(),discarded_fields:vec!["unrelated apps, raw vendor records, credentials, messages, repository/workflow content and usage hints".into()],source_bytes_retained:false}})
}

/// The next input-chain values for a normalized step. Preview values are not durable until committed.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ImportCheckpoint {
    pub run_id: Uuid,
    pub next_sequence: u32,
    pub previous_digest: String,
    pub status: SnapshotRunStatus,
    pub scopes: Vec<ScopeCheckpoint>,
}
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ScopeCheckpoint {
    pub dataset: Dataset,
    pub scope_kind: ScopeKind,
    pub scope_id: String,
    pub next_page: u32,
    pub previous_digest: String,
    pub final_page: bool,
}
pub fn import_checkpoint(observations: &[Observation]) -> Option<ImportCheckpoint> {
    let (payload, progress) = observations.iter().find_map(|o| {
        let p = o.saas_inventory.as_ref()?;
        if let Evidence::CollectionProgress(progress) = &p.evidence {
            Some((p, progress))
        } else {
            None
        }
    })?;
    Some(ImportCheckpoint {
        run_id: payload.collection_run_id,
        next_sequence: progress.sequence + 1,
        previous_digest: progress.digest.clone(),
        status: progress.status,
        scopes: observations
            .iter()
            .filter_map(|o| {
                let p = o.saas_inventory.as_ref()?;
                if let Evidence::SnapshotPage(page) = &p.evidence {
                    Some(ScopeCheckpoint {
                        dataset: p.dataset,
                        scope_kind: p.scope_kind,
                        scope_id: p.scope_id.clone(),
                        next_page: page.page_number + 1,
                        previous_digest: page.digest.clone(),
                        final_page: page.final_page,
                    })
                } else {
                    None
                }
            })
            .collect(),
    })
}
