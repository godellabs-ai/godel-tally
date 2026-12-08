//! Groups the estate projection into AI inventory rows: one AI item at one location.
//!
//! Rows consolidate only on keys the projection already made stable (estate node IDs, registry
//! provider IDs and connector-scoped application keys). Names, hostnames and addresses never
//! join rows here; cross-source device folding is confirmed separately by the identity resolver.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Serialize;
use sha2::{Digest, Sha256};
use tally_observation_buffer::estate::EstateRecord;
use uuid::Uuid;

/// Ordered strongest first. A row leads with its strongest state and keeps the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceState {
    RequestObserved,
    /// The local-host scanner saw the process, server or loaded model running at scan time.
    Running,
    NetworkContact,
    /// A browser on this computer recorded visits to the product; not a request.
    BrowserVisit,
    DnsLookup,
    ActivityReported,
    ProcessStart,
    /// Running at an earlier local-host scan, absent from that computer's latest one.
    Stopped,
    Configured,
    Installed,
    /// Model files on disk; nothing showed them running.
    FilesOnDisk,
    SeatAssigned,
    AccessGranted,
    Reported,
}

impl EvidenceState {
    pub const ALL: [Self; 14] = [
        Self::RequestObserved,
        Self::Running,
        Self::NetworkContact,
        Self::BrowserVisit,
        Self::DnsLookup,
        Self::ActivityReported,
        Self::ProcessStart,
        Self::Stopped,
        Self::Configured,
        Self::Installed,
        Self::FilesOnDisk,
        Self::SeatAssigned,
        Self::AccessGranted,
        Self::Reported,
    ];
    /// Activity is scoped to a time window; inventory states use current membership.
    #[must_use]
    pub fn is_activity(self) -> bool {
        matches!(
            self,
            Self::RequestObserved
                | Self::Running
                | Self::NetworkContact
                | Self::BrowserVisit
                | Self::DnsLookup
                | Self::ActivityReported
                | Self::ProcessStart
                | Self::Stopped
        )
    }
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RequestObserved => "request_observed",
            Self::Running => "running",
            Self::NetworkContact => "network_contact",
            Self::BrowserVisit => "browser_visit",
            Self::DnsLookup => "dns_lookup",
            Self::ActivityReported => "activity_reported",
            Self::ProcessStart => "process_start",
            Self::Stopped => "stopped",
            Self::Configured => "configured",
            Self::Installed => "installed",
            Self::FilesOnDisk => "files_on_disk",
            Self::SeatAssigned => "seat_assigned",
            Self::AccessGranted => "access_granted",
            Self::Reported => "reported",
        }
    }
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.as_str() == value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Surface {
    DeviceApp,
    Agent,
    Network,
    SaasApp,
    OauthApp,
    ManagedAgent,
    CloudResource,
    Mcp,
    LocalModel,
}

impl Surface {
    pub const ALL: [Self; 9] = [
        Self::DeviceApp,
        Self::Agent,
        Self::Network,
        Self::SaasApp,
        Self::OauthApp,
        Self::ManagedAgent,
        Self::CloudResource,
        Self::Mcp,
        Self::LocalModel,
    ];
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DeviceApp => "device_app",
            Self::Agent => "agent",
            Self::Network => "network",
            Self::SaasApp => "saas_app",
            Self::OauthApp => "oauth_app",
            Self::ManagedAgent => "managed_agent",
            Self::CloudResource => "cloud_resource",
            Self::Mcp => "mcp",
            Self::LocalModel => "local_model",
        }
    }
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::DeviceApp => "Device apps",
            Self::Agent => "Local agents",
            Self::Network => "Network / browser",
            Self::SaasApp => "SaaS apps",
            Self::OauthApp => "OAuth apps",
            Self::ManagedAgent => "Managed agents",
            Self::CloudResource => "Cloud AI",
            Self::Mcp => "MCP",
            Self::LocalModel => "Local models",
        }
    }
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|surface| surface.as_str() == value)
    }
}

/// The surface an AI item belongs to, the top level of the estate map: coding agents, MCP
/// servers, models, browsers, framework agents or AI apps. It groups the finer [`Surface`] (the kind of record)
/// the way people think about AI, whatever connector reported it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Coding,
    /// MCP servers: tools that agents use, counted apart from the agents.
    Mcp,
    Models,
    Browser,
    Framework,
    Apps,
}

impl Category {
    pub const ALL: [Self; 6] = [
        Self::Coding,
        Self::Mcp,
        Self::Models,
        Self::Browser,
        Self::Framework,
        Self::Apps,
    ];
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Coding => "coding",
            Self::Mcp => "mcp",
            Self::Models => "models",
            Self::Browser => "browser",
            Self::Framework => "framework",
            Self::Apps => "apps",
        }
    }
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Coding => "Coding agents",
            Self::Mcp => "MCP servers",
            Self::Models => "Models",
            Self::Browser => "Browsers",
            Self::Framework => "Framework agents",
            Self::Apps => "AI apps",
        }
    }
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|category| category.as_str() == value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Location {
    pub id: Option<Uuid>,
    /// `device`, `workload`, `source_address`, `tenant` or `account`.
    pub kind: &'static str,
    pub label: String,
    /// The projection keyed this device by a hostname reported by a non-inventory source.
    pub hostname_keyed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Evidence {
    pub state: EvidenceState,
    /// Estate record (edge or node) that carries this evidence.
    pub record_id: Uuid,
    pub relationship: String,
    pub connector_id: Uuid,
    pub connector_type: String,
    pub observation_id: Uuid,
    pub first_seen: i64,
    pub last_seen: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(rename = "mcp_evidence", skip_serializing_if = "Option::is_none")]
    pub mcp: Option<String>,
    /// Destination, tool or subject record this evidence refers to, when not the AI itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ReportedIdentity {
    pub label: String,
    /// `IdentityRole` value, or `source_reported_user` when the source gave no role.
    pub role: String,
    pub state: EvidenceState,
}

#[derive(Debug, Clone, Serialize)]
pub struct Row {
    pub key: String,
    pub name: String,
    pub ai_kind: String,
    /// Primary AI estate record, plus any folded records for the same product and device.
    pub ai_ids: Vec<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    pub surface: Surface,
    pub location: Option<Location>,
    pub evidence: Vec<Evidence>,
    pub related_ids: Vec<Uuid>,
    /// Identities the source reported inside the evidence itself (seat subjects, request users).
    pub reported_identities: Vec<ReportedIdentity>,
    pub search_terms: Vec<String>,
    pub first_seen: i64,
    pub last_seen: i64,
}

impl Row {
    /// The surface it is shown under; see [`Category`]. An identified product is shown where
    /// its signature says it belongs (Cursor is a coding agent whether it was found installed or
    /// running); anything else by the kind of record.
    #[must_use]
    pub fn category(&self) -> Category {
        match self.surface {
            // An agent running on a cloud workload is a framework agent, not a coding agent.
            Surface::Agent if self.location.as_ref().is_some_and(|l| l.kind == "workload") => {
                return Category::Framework;
            }
            Surface::Mcp => return Category::Mcp,
            _ => {}
        }
        if let Some(category) = self
            .product
            .as_deref()
            .and_then(tally_connectors::local_host::product_category)
        {
            return match category {
                tally_connectors::SoftwareCategory::Coding => Category::Coding,
                tally_connectors::SoftwareCategory::Models => Category::Models,
                tally_connectors::SoftwareCategory::Browser => Category::Browser,
                tally_connectors::SoftwareCategory::Apps => Category::Apps,
            };
        }
        match self.surface {
            Surface::Agent | Surface::Mcp => Category::Coding,
            Surface::LocalModel => Category::Models,
            // AI reached over the network: a hosted model endpoint is a model; a site or
            // product seen in proxy, DNS or browser records is a browser surface.
            Surface::Network if matches!(self.ai_kind.as_str(), "endpoint" | "model") => {
                Category::Models
            }
            Surface::Network => Category::Browser,
            Surface::ManagedAgent | Surface::CloudResource => Category::Framework,
            Surface::DeviceApp | Surface::SaasApp | Surface::OauthApp => Category::Apps,
        }
    }
    /// Strongest state among evidence that is in scope for `since` (activity) or current (inventory).
    #[must_use]
    pub fn state(&self, since: i64) -> Option<EvidenceState> {
        self.scoped(since).map(|e| e.state).min()
    }
    pub fn scoped(&self, since: i64) -> impl Iterator<Item = &Evidence> {
        self.evidence
            .iter()
            .filter(move |e| !e.state.is_activity() || e.last_seen >= since)
    }
    #[must_use]
    pub fn last_activity(&self, since: i64) -> i64 {
        self.scoped(since)
            .map(|e| e.last_seen)
            .max()
            .unwrap_or(self.last_seen)
    }
    /// List order, lowest first: rows with activity in the window before rows that are only
    /// installed, configured or on disk; then latest evidence, newest first; then strongest state.
    /// Without the first part, a computer scan's inventory (stamped at scan time) would bury
    /// browser use, which is dated by day.
    #[must_use]
    pub fn order(&self, since: i64) -> (bool, Reverse<i64>, Option<EvidenceState>) {
        let state = self.state(since);
        (
            !state.is_some_and(EvidenceState::is_activity),
            Reverse(self.last_activity(since)),
            state,
        )
    }
    #[must_use]
    pub fn matches(&self, term: &str) -> bool {
        term.is_empty()
            || self
                .search_terms
                .iter()
                .any(|value| value.to_lowercase().contains(term))
    }
    fn add(&mut self, evidence: Evidence) {
        self.first_seen = self.first_seen.min(evidence.first_seen);
        self.last_seen = self.last_seen.max(evidence.last_seen);
        if let Some(id) = evidence.related_id
            && !self.related_ids.contains(&id)
        {
            self.related_ids.push(id);
        }
        if !self
            .evidence
            .iter()
            .any(|e| e.record_id == evidence.record_id && e.state == evidence.state)
        {
            self.evidence.push(evidence);
        }
    }
}

/// Reviewed process-signature names that unambiguously identify a cataloged desktop application.
/// `claude.exe` is deliberately absent: it can be Claude Desktop or Claude Code.
/// Each running process shows under the installed app it belongs to, not as a second item.
const PROCESS_PRODUCTS: &[(&str, &str)] = &[
    ("Cursor", "cursor"),
    ("Claude Desktop", "claude"),
    ("Claude Code", "claude-code"),
    ("Codex", "codex"),
    ("ChatGPT desktop", "chatgpt"),
    ("ChatGPT Atlas", "chatgpt-atlas"),
    ("Google Antigravity", "antigravity"),
    ("Windsurf", "codeium"),
    ("Kiro", "kiro"),
    ("Trae", "trae"),
    ("Zed", "zed"),
    ("Aider", "aider"),
    ("opencode", "opencode"),
    ("Cursor Agent CLI", "cursor-agent"),
    ("Gemini CLI", "gemini-cli"),
    ("GitHub Copilot CLI", "github-copilot-cli"),
    ("Goose", "goose"),
    ("Perplexity", "perplexity"),
    ("Perplexity Comet", "comet"),
    ("Qwen Code", "qwen-code"),
    ("Crush", "crush"),
    ("Ollama", "ollama"),
    ("LM Studio", "lm-studio"),
    ("llama.cpp server", "llama-cpp"),
    ("Jan", "jan"),
    ("Msty", "msty"),
    ("GPT4All", "gpt4all"),
    ("AnythingLLM", "anythingllm"),
];

/// `model_server`, `local_model`, `model_files` and `model_runtime` come from the local-host
/// scanner: a loopback model server, a model it lists, model folders, and a runtime process.
const RUNTIME_KINDS: &[&str] = &[
    "agent",
    "mcp_server",
    "mcp_config",
    "software",
    "model_server",
    "local_model",
    "model_files",
    "model_runtime",
];
const TARGET_KINDS: &[&str] = &["endpoint", "model", "provider"];

#[must_use]
pub fn product(record: &EstateRecord) -> Option<String> {
    // Every model folder shares one scanner signature; that is not one product.
    if record.detail.kind == "model_files" {
        return None;
    }
    if let Some(software) = &record.detail.software {
        return Some(format!("software:{}", software.signature_id));
    }
    matches!(record.detail.kind.as_str(), "agent" | "model_runtime")
        .then(|| {
            PROCESS_PRODUCTS
                .iter()
                .find(|(name, _)| *name == record.detail.name)
                .map(|(_, id)| format!("software:{id}"))
        })
        .flatten()
}

fn key(parts: &[&str]) -> String {
    let digest = Sha256::digest(parts.join("\u{1f}").as_bytes());
    digest[..12]
        .iter()
        .fold(String::with_capacity(24), |mut out, b| {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
            out
        })
}

fn surface_for(ai: &EstateRecord, relationship: &str) -> Surface {
    let detail = &ai.detail;
    match detail.kind.as_str() {
        "software" => Surface::DeviceApp,
        "model_server" | "local_model" | "model_files" => Surface::LocalModel,
        "mcp_server" | "mcp_tool" | "mcp_config" => Surface::Mcp,
        "saas_application" | "saas_seat" => Surface::SaasApp,
        "managed_agent_inventory" => Surface::ManagedAgent,
        "oauth_application" | "identity_application" | "oauth_grant" | "oauth_token" => {
            Surface::OauthApp
        }
        "endpoint" | "model" | "provider" if relationship.is_empty() => Surface::CloudResource,
        "endpoint" | "model" | "provider" => Surface::Network,
        "workload" => Surface::CloudResource,
        _ if detail.mcp_server_key.is_some() => Surface::Mcp,
        _ if relationship.is_empty() && detail.region.is_some() => Surface::CloudResource,
        _ => Surface::Agent,
    }
}

fn mcp_evidence(record: &EstateRecord) -> Option<String> {
    let value = serde_json::to_value(record.detail.mcp_evidence.as_ref()?).ok()?;
    value.as_str().map(str::to_owned)
}

fn mcp_state(ai: &EstateRecord) -> Option<EvidenceState> {
    Some(match mcp_evidence(ai)?.as_str() {
        "tool_call" | "tool_denied" => EvidenceState::RequestObserved,
        "protocol" | "tool_listed" | "catalog_contact" | "path_heuristic" => {
            EvidenceState::NetworkContact
        }
        "configuration" => EvidenceState::Configured,
        "process_signature" => EvidenceState::ProcessStart,
        _ => return None,
    })
}

fn state_for(relationship: &str, ai: &EstateRecord) -> EvidenceState {
    match relationship {
        "has installed" => EvidenceState::Installed,
        "is running" => EvidenceState::Running,
        "stores" => EvidenceState::FilesOnDisk,
        "reported start" => EvidenceState::ProcessStart,
        "declares" | "hosts" | "contains" | "configured to use" => EvidenceState::Configured,
        "connects to" | "observed connection" => EvidenceState::NetworkContact,
        "visited" => EvidenceState::BrowserVisit,
        "queried" => EvidenceState::DnsLookup,
        "calls" => EvidenceState::RequestObserved,
        "runs" => mcp_state(ai).unwrap_or(if ai.detail.state.as_deref() == Some("declared") {
            EvidenceState::Configured
        } else {
            EvidenceState::ActivityReported
        }),
        _ => match ai.detail.kind.as_str() {
            "software" | "saas_application" => EvidenceState::Installed,
            "saas_seat" => EvidenceState::SeatAssigned,
            "oauth_grant" | "oauth_token" => EvidenceState::AccessGranted,
            "managed_agent_inventory"
            | "mcp_config"
            | "oauth_application"
            | "identity_application" => EvidenceState::Configured,
            _ => mcp_state(ai).unwrap_or(match ai.detail.observation_kind.as_deref() {
                Some("dns_query") => EvidenceState::DnsLookup,
                Some("http_metadata" | "network_flow" | "cloud_usage") if ai.detail.ai_request => {
                    EvidenceState::RequestObserved
                }
                Some("http_metadata" | "network_flow") => EvidenceState::NetworkContact,
                Some("cloud_resource" | "kubernetes_resource" | "saas_capability") => {
                    EvidenceState::Configured
                }
                // Older records and other kinds do not say what was established.
                _ => EvidenceState::Reported,
            }),
        },
    }
}

#[cfg(test)]
pub(super) fn evidence_for_test(record: &EstateRecord, state: EvidenceState) -> Evidence {
    evidence(record, state, None)
}

fn evidence(record: &EstateRecord, state: EvidenceState, related_id: Option<Uuid>) -> Evidence {
    let detail = &record.detail;
    Evidence {
        state,
        record_id: record.id,
        relationship: if record.record_type == "edge" {
            detail.kind.clone()
        } else {
            String::new()
        },
        connector_id: detail.connector_id,
        connector_type: detail.connector_type.clone(),
        observation_id: detail.observation_id,
        first_seen: record.first_seen,
        last_seen: record.last_seen,
        // An action (allowed, blocked, denied) belongs to activity; inventory sources report
        // collection steps such as `resource_enumerated` there, which are not actions.
        outcome: detail
            .outcome
            .clone()
            .or_else(|| {
                (mcp_evidence(record).as_deref() == Some("tool_denied"))
                    .then(|| "Denied".to_owned())
            })
            .filter(|_| state.is_activity()),
        mcp: mcp_evidence(record),
        related_id,
    }
}

fn tenant_location(record: &EstateRecord) -> Option<Location> {
    let label = |provider: serde_json::Value, scope: Option<serde_json::Value>, id: &str| {
        let provider = match provider.as_str().unwrap_or("source") {
            "teams" => "Microsoft Teams".to_owned(),
            "github" => "GitHub".to_owned(),
            "slack" => "Slack".to_owned(),
            "aws_agent_core" => "AWS AgentCore".to_owned(),
            "vertex_agent_engine" => "Vertex AI Agent Engine".to_owned(),
            "entra" => "Microsoft Entra".to_owned(),
            "google_workspace" => "Google Workspace".to_owned(),
            "okta" => "Okta".to_owned(),
            "generic" => "SaaS inventory".to_owned(),
            other => other.replace('_', " "),
        };
        let scope = scope
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .map(|s| s.replace('_', " "));
        match scope {
            Some(scope) => format!("{provider} · {scope} {id}"),
            None => format!("{provider} · tenant {id}"),
        }
    };
    if let Some(saas) = &record.detail.saas_inventory {
        // A user or group scope reads as the subject the source names, not its native ID.
        let subject = match &saas.evidence {
            tally_core::SaasInventoryEvidence::Record(
                tally_core::SaasInventoryRecord::ApplicationInstallation {
                    subject: Some(subject),
                    ..
                },
            ) if subject.source_id == saas.scope_id => subject.identity.as_ref().and_then(|i| {
                [&i.email, &i.display_label]
                    .into_iter()
                    .flatten()
                    .find(|v| !v.is_empty())
                    .cloned()
            }),
            _ => None,
        };
        return Some(Location {
            id: None,
            kind: "tenant",
            label: label(
                serde_json::to_value(saas.provider).ok()?,
                serde_json::to_value(saas.scope_kind).ok(),
                subject.as_deref().unwrap_or(&saas.scope_id),
            ),
            hostname_keyed: false,
        });
    }
    if let Some(oauth) = &record.detail.oauth {
        return Some(Location {
            id: None,
            kind: "tenant",
            label: label(
                serde_json::to_value(oauth.provider).ok()?,
                None,
                &oauth.tenant_id,
            ),
            hostname_keyed: false,
        });
    }
    record.detail.region.as_ref().map(|region| {
        let kind = &record.detail.connector_type;
        let cloud = if kind.starts_with("aws") {
            "AWS".to_owned()
        } else if kind.starts_with("azure") {
            "Azure".to_owned()
        } else if kind.starts_with("gcp") {
            "Google Cloud".to_owned()
        } else {
            kind.replace('_', " ")
        };
        Location {
            id: None,
            kind: "account",
            label: format!("{cloud} · {region}"),
            hostname_keyed: false,
        }
    })
}

fn location_of(node: &EstateRecord) -> Location {
    let detail = &node.detail;
    // An address-only origin can be a proxy or NAT, however the projection keyed it.
    let source_address = detail.kind == "device"
        && (detail.state.as_deref() == Some("source address")
            || (detail.hostname.is_none() && detail.source_ip.as_deref() == Some(&detail.name)));
    Location {
        id: Some(node.id),
        kind: if detail.kind == "workload" {
            "workload"
        } else if source_address {
            "source_address"
        } else {
            "device"
        },
        label: match (&detail.namespace, detail.kind.as_str()) {
            (Some(namespace), "workload") => format!("{} · {namespace}", detail.name),
            _ => detail.name.clone(),
        },
        // Software and local-host devices are connector-scoped by their source; other devices
        // are keyed by a reported hostname and may merge equal names across sources.
        hostname_keyed: detail.kind == "device"
            && !source_address
            && detail.software.is_none()
            && detail.connector_type != tally_observation_buffer::estate::LOCAL_HOST_CONNECTOR_TYPE,
    }
}

fn parent_app_key(record: &EstateRecord) -> Option<String> {
    let detail = &record.detail;
    let app = detail
        .saas_inventory
        .as_ref()
        .and_then(|s| s.application_key.clone())
        .or_else(|| {
            detail
                .oauth
                .as_ref()
                .and_then(|o| o.application_key.clone())
        })?;
    Some(format!("{}:{app}", detail.connector_id))
}

fn app_name(record: &EstateRecord) -> String {
    let detail = &record.detail;
    if let Some(app) = detail.oauth.as_ref().and_then(|o| o.application.as_ref()) {
        return app.name.clone();
    }
    if let Some(tally_core::SaasInventoryEvidence::Record(record)) =
        detail.saas_inventory.as_ref().map(|s| &s.evidence)
    {
        return match record {
            tally_core::SaasInventoryRecord::ApplicationInstallation { application, .. }
            | tally_core::SaasInventoryRecord::SeatAssignment { application, .. } => {
                application.name.clone()
            }
            tally_core::SaasInventoryRecord::ManagedAgent { name, .. } => name.clone(),
        };
    }
    detail.name.clone()
}

/// Identity the source reported inside the inventory record itself (seat or grant subject).
fn subject_label(record: &EstateRecord) -> Option<(String, &'static str)> {
    let detail = &record.detail;
    let label = |i: Option<&tally_core::IdentityObservation>, fallback: &str| {
        i.and_then(|i| {
            i.email
                .clone()
                .or_else(|| i.display_label.clone())
                .or_else(|| i.source_subject.clone())
        })
        .unwrap_or_else(|| fallback.to_owned())
    };
    if let Some(tally_core::SaasInventoryEvidence::Record(
        tally_core::SaasInventoryRecord::SeatAssignment { subject, .. },
    )) = detail.saas_inventory.as_ref().map(|s| &s.evidence)
    {
        let role = match subject.kind {
            tally_core::SaasSubjectKind::ServicePrincipal => "service_principal",
            tally_core::SaasSubjectKind::Group => "associated_group",
            tally_core::SaasSubjectKind::User => "associated_user",
        };
        return Some((label(subject.identity.as_ref(), &subject.source_id), role));
    }
    let principal = match detail.oauth.as_ref().map(|o| &o.evidence)? {
        tally_core::OAuthEvidence::Grant(grant) => &grant.principal,
        tally_core::OAuthEvidence::TokenMetadata(token) => &token.principal,
        _ => return None,
    };
    let role = match principal.kind {
        tally_core::OAuthPrincipalKind::ServicePrincipal => "service_principal",
        // A tenant-wide consent has no individual subject.
        tally_core::OAuthPrincipalKind::Tenant => return None,
        tally_core::OAuthPrincipalKind::User => "associated_user",
    };
    Some((
        label(principal.identity.as_ref(), &principal.source_id),
        role,
    ))
}

fn push_identity(list: &mut Vec<ReportedIdentity>, identity: ReportedIdentity) {
    if !list.contains(&identity) {
        list.push(identity);
    }
}

struct Builder {
    rows: BTreeMap<String, Row>,
}

impl Builder {
    fn row(
        &mut self,
        key: String,
        ai: &EstateRecord,
        name: String,
        surface: Surface,
        location: Option<Location>,
    ) -> &mut Row {
        self.rows.entry(key.clone()).or_insert_with(|| Row {
            key,
            name,
            ai_kind: ai.detail.kind.clone(),
            ai_ids: vec![ai.id],
            product: product(ai),
            surface,
            location,
            evidence: Vec::new(),
            related_ids: Vec::new(),
            reported_identities: Vec::new(),
            search_terms: Vec::new(),
            first_seen: i64::MAX,
            last_seen: i64::MIN,
        })
    }
}

/// A watching local-host scanner sends a snapshot only when something changes, so running
/// evidence older than its computer's latest snapshot was not running at that scan.
/// `latest` maps each local-host source to its latest snapshot time in milliseconds.
pub fn mark_stopped(rows: &mut [Row], latest: &std::collections::HashMap<Uuid, i64>) {
    for evidence in rows.iter_mut().flat_map(|row| row.evidence.iter_mut()) {
        if evidence.state == EvidenceState::Running
            && latest
                .get(&evidence.connector_id)
                .is_some_and(|at| evidence.last_seen + 1_000 < *at)
        {
            evidence.state = EvidenceState::Stopped;
        }
    }
}

/// MCP servers a computer's latest snapshot no longer lists were removed from its settings:
/// configuration evidence older than that snapshot is dropped, and a row left with no evidence
/// is removed. Only for sources whose latest scan read every MCP settings file (`complete`), so
/// a server is never dropped because its file could not be read.
pub fn drop_removed_mcp(
    rows: &mut Vec<Row>,
    latest: &std::collections::HashMap<Uuid, i64>,
    complete: &std::collections::HashSet<Uuid>,
) {
    for row in rows.iter_mut().filter(|row| row.surface == Surface::Mcp) {
        row.evidence.retain(|evidence| {
            !(evidence.state == EvidenceState::Configured
                && complete.contains(&evidence.connector_id)
                && latest
                    .get(&evidence.connector_id)
                    .is_some_and(|at| evidence.last_seen + 1_000 < *at))
        });
    }
    rows.retain(|row| row.surface != Surface::Mcp || !row.evidence.is_empty());
}

/// Builds every inventory row from a complete estate read. Pure and deterministic.
#[must_use]
#[allow(clippy::too_many_lines)] // One pass per relationship family keeps the grouping rules together.
pub fn group(records: &[EstateRecord]) -> Vec<Row> {
    let nodes: HashMap<Uuid, &EstateRecord> = records
        .iter()
        .filter(|r| r.record_type == "node")
        .map(|r| (r.id, r))
        .collect();
    let edges: Vec<&EstateRecord> = records.iter().filter(|r| r.record_type == "edge").collect();
    let mut provider_of = HashMap::<Uuid, Uuid>::new();
    for edge in &edges {
        if edge.detail.kind == "provided by"
            && let (Some(source), Some(target)) = (edge.detail.source, edge.detail.target)
        {
            provider_of.entry(source).or_insert(target);
        }
    }
    let mut builder = Builder {
        rows: BTreeMap::new(),
    };
    let mut runtime_network = Vec::new();
    let mut tools = HashMap::<Uuid, Vec<Uuid>>::new();
    let mut runtime_links = HashMap::<Uuid, Vec<Uuid>>::new();
    let mut reported = HashMap::<Uuid, Vec<ReportedIdentity>>::new();
    let mut targets_used = BTreeSet::<Uuid>::new();
    // A scanned computer's account owns the browser history its visits come from.
    let mut scan_accounts = HashMap::<Uuid, Vec<&EstateRecord>>::new();
    for edge in &edges {
        if edge.detail.kind == "observed on"
            && edge.detail.connector_type
                == tally_observation_buffer::estate::LOCAL_HOST_CONNECTOR_TYPE
            && let (Some(person), Some(device)) = (
                edge.detail.source.and_then(|id| nodes.get(&id).copied()),
                edge.detail.target,
            )
        {
            scan_accounts.entry(device).or_default().push(person);
        }
    }

    for edge in &edges {
        let (Some(source), Some(target)) = (
            edge.detail.source.and_then(|id| nodes.get(&id).copied()),
            edge.detail.target.and_then(|id| nodes.get(&id).copied()),
        ) else {
            continue;
        };
        let relationship = edge.detail.kind.as_str();
        let located = matches!(source.detail.kind.as_str(), "device" | "workload");
        match relationship {
            "has installed" | "reported start" | "runs" | "declares" | "connects to" | "hosts"
            | "contains" | "is running" | "stores"
                if located && RUNTIME_KINDS.contains(&target.detail.kind.as_str()) =>
            {
                let surface = if relationship == "reported start" && target.detail.kind == "agent" {
                    Surface::Agent
                } else {
                    surface_for(target, relationship)
                };
                let state = state_for(relationship, target);
                // Process signatures key every process instance separately. Repeated starts of
                // the same reviewed signature on one device record are one AI at one location.
                // An agent on a device that the same source saw running (for example in a
                // network event) is the same tool as its reported starts there.
                let device_agent = source.detail.kind == "device"
                    && target.detail.kind == "agent"
                    && relationship == "runs";
                let row_key = if relationship == "reported start" || device_agent {
                    key(&[
                        "start",
                        &source.id.to_string(),
                        &target.detail.kind,
                        &target.detail.name,
                    ])
                } else if relationship == "has installed" && target.detail.kind == "software" {
                    // Inventory sources key each reported version (and app record) separately.
                    // Versions of one identified product on one device are one installed AI;
                    // each version node stays in the row's evidence and ids.
                    key(&[
                        "installed",
                        &source.id.to_string(),
                        &target.detail.kind,
                        &target.detail.name,
                    ])
                } else {
                    key(&["at", &source.id.to_string(), &target.id.to_string()])
                };
                let row = builder.row(
                    row_key,
                    target,
                    target.detail.name.clone(),
                    surface,
                    Some(location_of(source)),
                );
                if !row.ai_ids.contains(&target.id) {
                    row.ai_ids.push(target.id);
                }
                row.add(evidence(edge, state, None));
            }
            "queried" | "observed connection" | "visited" | "calls" | "configured to use"
                if TARGET_KINDS.contains(&target.detail.kind.as_str()) =>
            {
                let ai = provider_of
                    .get(&target.id)
                    .and_then(|id| nodes.get(id).copied())
                    .unwrap_or(target);
                targets_used.insert(target.id);
                targets_used.insert(ai.id);
                let state = state_for(relationship, ai);
                let related = (ai.id != target.id).then_some(target.id);
                if located {
                    let row = builder.row(
                        key(&["net", &source.id.to_string(), &ai.id.to_string()]),
                        ai,
                        ai.detail.name.clone(),
                        Surface::Network,
                        Some(location_of(source)),
                    );
                    row.add(evidence(edge, state, related));
                    if relationship == "visited" {
                        for person in scan_accounts.get(&source.id).into_iter().flatten() {
                            push_identity(
                                &mut row.reported_identities,
                                ReportedIdentity {
                                    label: person.detail.name.clone(),
                                    role: "source_reported_user".into(),
                                    state,
                                },
                            );
                        }
                    }
                } else if source.detail.kind == "identity" {
                    let row = builder.row(
                        key(&["person", &source.id.to_string(), &ai.id.to_string()]),
                        ai,
                        ai.detail.name.clone(),
                        Surface::Network,
                        None,
                    );
                    row.add(evidence(edge, state, related));
                    push_identity(
                        &mut row.reported_identities,
                        ReportedIdentity {
                            label: source.detail.name.clone(),
                            role: "source_reported_user".into(),
                            state,
                        },
                    );
                } else {
                    runtime_network.push((source.id, *edge, state, related.or(Some(ai.id))));
                }
            }
            "exposes" => tools.entry(source.id).or_default().push(target.id),
            "calls" | "spawns" | "parent of" => {
                runtime_links.entry(source.id).or_default().push(target.id);
            }
            "associated with" if source.detail.kind == "identity" => {
                reported
                    .entry(target.id)
                    .or_default()
                    .push(ReportedIdentity {
                        label: source.detail.name.clone(),
                        role: "associated_user".into(),
                        state: state_for("", target),
                    });
            }
            _ => {}
        }
    }

    // Requests made by a local runtime are evidence about that runtime at its location.
    for (runtime, edge, state, related) in runtime_network {
        let keys: Vec<String> = builder
            .rows
            .values()
            .filter(|row| row.ai_ids.contains(&runtime))
            .map(|row| row.key.clone())
            .collect();
        if keys.is_empty() {
            let node = nodes[&runtime];
            builder
                .row(
                    key(&["ai", &runtime.to_string()]),
                    node,
                    node.detail.name.clone(),
                    surface_for(node, "runs"),
                    None,
                )
                .add(evidence(edge, state, related));
        } else {
            for key in keys {
                if let Some(row) = builder.rows.get_mut(&key) {
                    row.add(evidence(edge, state, related));
                }
            }
        }
    }

    // Standalone inventory: tenant applications, managed and cloud agents, unlocated runtimes.
    let located: BTreeSet<Uuid> = builder
        .rows
        .values()
        .flat_map(|row| row.ai_ids.iter().copied())
        .collect();
    let mut parents = HashMap::<String, Vec<String>>::new();
    let mut children = Vec::new();
    for node in records.iter().filter(|r| r.record_type == "node") {
        let kind = node.detail.kind.as_str();
        match kind {
            "saas_seat" | "oauth_grant" | "oauth_token" => children.push(node),
            "saas_application"
            | "managed_agent_inventory"
            | "oauth_application"
            | "identity_application" => {
                let row_key = key(&["ai", &node.id.to_string()]);
                builder
                    .row(
                        row_key.clone(),
                        node,
                        app_name(node),
                        surface_for(node, ""),
                        tenant_location(node),
                    )
                    .add(evidence(node, state_for("", node), None));
                if let Some(parent) = parent_app_key(node) {
                    parents.entry(parent).or_default().push(row_key);
                }
            }
            "agent" | "mcp_server" | "mcp_config" | "software" | "workload"
                if !located.contains(&node.id) =>
            {
                // A workload that hosts a runtime is a location, not an AI item.
                let hosts = edges.iter().any(|e| {
                    e.detail.source == Some(node.id)
                        && matches!(e.detail.kind.as_str(), "hosts" | "contains")
                });
                let is_target = edges.iter().any(|e| e.detail.target == Some(node.id));
                // Managed cloud AI resources are items; other workloads are locations. Nodes
                // stored before the label carried the service and kind are known by the old label.
                let managed_resource = node.detail.workload_kind.as_deref()
                    == Some(tally_observation_buffer::estate::MANAGED_AI_RESOURCE)
                    || node.detail.name == "Managed AI resource";
                if hosts || (kind == "workload" && !managed_resource) {
                    continue;
                }
                if is_target
                    && kind != "workload"
                    && runtime_links.values().flatten().any(|id| *id == node.id)
                {
                    // A child runtime reached only through a parent appears in the parent's context.
                    continue;
                }
                builder
                    .row(
                        key(&["ai", &node.id.to_string()]),
                        node,
                        node.detail.name.clone(),
                        surface_for(node, ""),
                        tenant_location(node),
                    )
                    .add(evidence(node, state_for("", node), None));
            }
            "endpoint" | "model" | "provider" if !targets_used.contains(&node.id) => {
                // Cloud usage or catalog evidence without any reported origin.
                let anchored = provider_of.contains_key(&node.id)
                    && provider_of
                        .get(&node.id)
                        .is_some_and(|p| targets_used.contains(p));
                if anchored || kind == "endpoint" && provider_of.contains_key(&node.id) {
                    continue;
                }
                let state = state_for("", node);
                let surface = if matches!(
                    state,
                    EvidenceState::DnsLookup | EvidenceState::NetworkContact
                ) || node.detail.observation_kind.as_deref()
                    == Some("http_metadata")
                {
                    Surface::Network
                } else {
                    Surface::CloudResource
                };
                builder
                    .row(
                        key(&["ai", &node.id.to_string()]),
                        node,
                        node.detail.name.clone(),
                        surface,
                        tenant_location(node),
                    )
                    .add(evidence(node, state, None));
            }
            _ => {}
        }
    }
    // Seats, grants and tokens are associations of their application, not separate AI items.
    for child in children {
        let state = state_for("", child);
        let targets = parent_app_key(child)
            .and_then(|parent| parents.get(&parent).cloned())
            .unwrap_or_default();
        let targets = if targets.is_empty() {
            let row_key = key(&[
                "app",
                &parent_app_key(child).unwrap_or_else(|| child.id.to_string()),
            ]);
            builder.row(
                row_key.clone(),
                child,
                app_name(child),
                surface_for(child, ""),
                tenant_location(child),
            );
            if let Some(parent) = parent_app_key(child) {
                parents.entry(parent).or_default().push(row_key.clone());
            }
            vec![row_key]
        } else {
            targets
        };
        let subject = subject_label(child);
        for target in targets {
            if let Some(row) = builder.rows.get_mut(&target) {
                row.add(evidence(child, state, Some(child.id)));
                if let Some((label, role)) = &subject {
                    push_identity(
                        &mut row.reported_identities,
                        ReportedIdentity {
                            label: label.clone(),
                            role: (*role).into(),
                            state,
                        },
                    );
                }
            }
        }
    }

    let mut rows: Vec<Row> = builder.rows.into_values().collect();
    for row in &mut rows {
        let primary = row.ai_ids[0];
        for id in tools
            .get(&primary)
            .into_iter()
            .chain(runtime_links.get(&primary))
            .flatten()
        {
            if !row.related_ids.contains(id) {
                row.related_ids.push(*id);
            }
        }
        for identity in reported.get(&primary).into_iter().flatten() {
            push_identity(&mut row.reported_identities, identity.clone());
        }
        row.evidence
            .sort_by(|a, b| a.state.cmp(&b.state).then(b.last_seen.cmp(&a.last_seen)));
        let mut terms = vec![row.name.clone(), row.surface.label().to_owned()];
        terms.extend(row.location.as_ref().map(|l| l.label.clone()));
        terms.extend(row.product.clone());
        terms.extend(row.reported_identities.iter().map(|i| i.label.clone()));
        terms.extend(
            row.evidence
                .iter()
                .map(|e| e.connector_type.replace('_', " ")),
        );
        terms.extend(
            row.related_ids
                .iter()
                .filter_map(|id| nodes.get(id))
                .map(|node| node.detail.name.clone()),
        );
        terms.sort();
        terms.dedup();
        row.search_terms = terms;
    }
    rows
}

/// Pairs of rows for one product on one device record, such as an installed app and its running
/// process. They need no resolver: the device record is the same. Two installed rows stay apart
/// (an extension in two editors).
#[must_use]
pub fn same_device_pairs(rows: &[Row]) -> Vec<(usize, usize)> {
    let mut by_product = BTreeMap::<(&str, Uuid), Vec<usize>>::new();
    for (index, row) in rows.iter().enumerate() {
        if let (
            Some(product),
            Some(Location {
                kind: "device",
                id: Some(id),
                ..
            }),
        ) = (&row.product, &row.location)
        {
            by_product.entry((product, *id)).or_default().push(index);
        }
    }
    let mut pairs = Vec::new();
    for indexes in by_product.values() {
        for (n, &a) in indexes.iter().enumerate() {
            for &b in &indexes[n + 1..] {
                if !(rows[a].ai_kind == "software" && rows[b].ai_kind == "software") {
                    pairs.push((a, b));
                }
            }
        }
    }
    pairs
}

/// Pairs of rows that may describe one product on one device: same product, different device
/// records. The caller confirms each pair with the identity resolver before folding.
#[must_use]
pub fn fold_candidates(rows: &[Row]) -> Vec<(usize, usize)> {
    let mut by_product = BTreeMap::<&str, Vec<usize>>::new();
    for (index, row) in rows.iter().enumerate() {
        if let (Some(product), Some(location)) = (&row.product, &row.location)
            && location.kind == "device"
        {
            by_product.entry(product).or_default().push(index);
        }
    }
    let mut pairs = Vec::new();
    for indexes in by_product.values() {
        for (n, &a) in indexes.iter().enumerate() {
            for &b in &indexes[n + 1..] {
                let (la, lb) = (rows[a].location.as_ref(), rows[b].location.as_ref());
                // Hostname equality only nominates a pair; it never folds on its own.
                if la.map(|l| l.id) != lb.map(|l| l.id)
                    && la.map(|l| l.label.to_lowercase()) == lb.map(|l| l.label.to_lowercase())
                    && rows[a].ai_kind != rows[b].ai_kind
                {
                    pairs.push((a, b));
                }
            }
        }
    }
    pairs
}

/// Folds confirmed pairs. The software (inventory) row is kept as the primary record.
#[must_use]
pub fn fold(mut rows: Vec<Row>, confirmed: &[(usize, usize)]) -> Vec<Row> {
    fn root(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }
    let mut parent: Vec<usize> = (0..rows.len()).collect();
    for &(a, b) in confirmed {
        let (ra, rb) = (root(&mut parent, a), root(&mut parent, b));
        if ra != rb {
            let (keep, drop) = if rows[rb].ai_kind == "software" {
                (rb, ra)
            } else {
                (ra, rb)
            };
            parent[drop] = keep;
        }
    }
    let mut merged = BTreeMap::<usize, Vec<usize>>::new();
    for i in 0..rows.len() {
        let r = root(&mut parent, i);
        merged.entry(r).or_default().push(i);
    }
    let mut taken: Vec<Option<Row>> = rows.drain(..).map(Some).collect();
    let mut out = Vec::new();
    for (keep, members) in merged {
        let mut row = taken[keep].take().expect("row");
        for member in members.into_iter().filter(|m| *m != keep) {
            let other = taken[member].take().expect("row");
            row.ai_ids.extend(other.ai_ids);
            for e in other.evidence {
                row.add(e);
            }
            for id in other.related_ids {
                if !row.related_ids.contains(&id) {
                    row.related_ids.push(id);
                }
            }
            for identity in other.reported_identities {
                push_identity(&mut row.reported_identities, identity);
            }
            row.search_terms.extend(other.search_terms);
            if let (Some(location), Some(other)) = (&mut row.location, other.location) {
                location.hostname_keyed |= other.hostname_keyed;
            }
        }
        row.reported_identities.sort();
        row.reported_identities.dedup();
        row.search_terms.sort();
        row.search_terms.dedup();
        row.evidence
            .sort_by(|a, b| a.state.cmp(&b.state).then(b.last_seen.cmp(&a.last_seen)));
        out.push(row);
    }
    out
}
