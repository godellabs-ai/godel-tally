//! Upload contract for the local-host scanner.
//!
//! Only facts derived on the device cross this boundary. There is no field for a URL, page
//! title, visit time, visit count, browser profile name, command line, MCP argument,
//! environment variable or credential, and validation rejects values shaped like a URL.
//! Browser history is reduced on the device to one row per registry product and browser.
use std::collections::BTreeSet;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{Hostname, SnapshotCollectionStatus};

pub const LOCAL_HOST_CONTRACT_VERSION: &str = "local-host/1";
pub const LOCAL_HOST_MAX_RECORDS: usize = 2048;
pub const LOCAL_HOST_MAX_COLLECTORS: usize = 64;
pub const LOCAL_HOST_MAX_MODELS_PER_SERVER: usize = 64;
/// Chromium keeps 90 days of history; older activity is not reported.
pub const LOCAL_HOST_BROWSER_LOOKBACK_DAYS: i64 = 90;
pub const LOCAL_HOST_ACTIVE_WINDOW_DAYS: u8 = 30;
const MAX_CLOCK_SKEW_MINUTES: i64 = 5;

/// One complete scan of one OS account on one machine. Live mode sends a new snapshot only
/// when its content changes, so a browser product changes at most once per day.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalHostSnapshot {
    pub contract_version: String,
    pub run_id: Uuid,
    pub collected_at: DateTime<Utc>,
    pub mode: LocalHostScanMode,
    pub device: LocalHostDevice,
    pub account: LocalHostAccount,
    pub signature_versions: LocalHostSignatureVersions,
    pub collectors: Vec<LocalHostCollector>,
    pub records: Vec<LocalHostRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LocalHostScanMode {
    Initial,
    Live,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalHostDevice {
    /// `lh1_` and a lowercase hex HMAC-SHA256 of the OS machine ID, computed on the device with
    /// a per-installation salt. The raw machine ID never leaves the device.
    pub device_key: String,
    /// Chosen by the user at consent time; defaults to the hostname.
    pub label: String,
    pub os: LocalHostOs,
    pub os_version: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LocalHostOs {
    Linux,
    Macos,
    Windows,
}

/// The OS account that ran the scan. Only that account's own files are read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalHostAccount {
    /// As the OS reports it, for example `jdoe`, `CORP\jdoe` or `AzureAD\jdoe@example.com`.
    pub name: String,
    pub kind: LocalHostAccountKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LocalHostAccountKind {
    Person,
    /// `root`, `SYSTEM` and service accounts; never resolved to a person.
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalHostSignatureVersions {
    pub registry: String,
    pub software: String,
    pub process: String,
}

/// Coverage for one collector, optionally for one browser or client. A collector that could
/// not run is reported as a gap rather than omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalHostCollector {
    pub kind: LocalHostCollectorKind,
    pub scope: Option<String>,
    pub status: SnapshotCollectionStatus,
    pub examined: u32,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum LocalHostCollectorKind {
    BrowserHistory,
    InstalledApplications,
    Extensions,
    Processes,
    ModelServers,
    ModelArtifacts,
    McpConfigs,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum BrowserFamily {
    Chrome,
    Edge,
    Brave,
    Arc,
    Opera,
    Vivaldi,
    Chromium,
    Firefox,
    Safari,
    // Added after the original browsers so existing ordering holds.
    Comet,
    Dia,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionHost {
    Vscode,
    Cursor,
    Windsurf,
    Jetbrains,
    Chrome,
    Edge,
    Brave,
    Firefox,
    // VS Code-compatible editors. Added after the original hosts so existing ordering holds.
    Antigravity,
    Kiro,
    Trae,
    Vscodium,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ModelStore {
    Ollama,
    HuggingFace,
    LmStudio,
    LlamaCpp,
    Gpt4all,
}

impl ExtensionHost {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Vscode => "VS Code",
            Self::Cursor => "Cursor",
            Self::Windsurf => "Windsurf",
            Self::Jetbrains => "JetBrains",
            Self::Chrome => "Chrome",
            Self::Edge => "Edge",
            Self::Brave => "Brave",
            Self::Firefox => "Firefox",
            Self::Antigravity => "Antigravity",
            Self::Kiro => "Kiro",
            Self::Trae => "Trae",
            Self::Vscodium => "VSCodium",
        }
    }
}

impl ModelStore {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Ollama => "Ollama",
            Self::HuggingFace => "Hugging Face",
            Self::LmStudio => "LM Studio",
            Self::LlamaCpp => "llama.cpp",
            Self::Gpt4all => "GPT4All",
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum McpClient {
    ClaudeDesktop,
    ClaudeCode,
    Cursor,
    Vscode,
    Windsurf,
    // Added after the original clients so existing ordering holds.
    Codex,
    GeminiCli,
    Antigravity,
    Kiro,
    CopilotCli,
    Cline,
}

impl McpClient {
    /// The name people know the client by, as the web console shows it.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::ClaudeDesktop => "Claude Desktop",
            Self::ClaudeCode => "Claude Code",
            Self::Cursor => "Cursor",
            Self::Vscode => "VS Code",
            Self::Windsurf => "Windsurf",
            Self::Codex => "Codex",
            Self::GeminiCli => "Gemini CLI",
            Self::Antigravity => "Antigravity",
            Self::Kiro => "Kiro",
            Self::CopilotCli => "Copilot CLI",
            Self::Cline => "Cline",
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum McpTransport {
    Stdio,
    Http,
    Sse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum LocalHostRecord {
    /// A registry product seen in this browser's history. A visit is not a prompt or request.
    BrowserAiUse {
        product_id: String,
        browser: BrowserFamily,
        last_active_day: NaiveDate,
        /// Distinct days with a visit in the 30 days ending on the collection day.
        active_days_30: u8,
    },
    /// Presence does not prove execution.
    InstalledApplication {
        signature_id: String,
        name: String,
        version: Option<String>,
        publisher: Option<String>,
        bundle_id: Option<String>,
    },
    Extension {
        host: ExtensionHost,
        extension_id: String,
        version: Option<String>,
        signature_id: String,
    },
    /// A signature match on a process running at collection time. No PID or command line.
    RunningProcess {
        kind: String,
        name: String,
    },
    /// A loopback model server that answered a registry fingerprint, with the models it lists.
    /// A listed model is only available to the server; `loaded_models` are the ones the server
    /// reported loaded in memory at collection time, a subset of `models`.
    ModelServer {
        fingerprint_id: String,
        port: u16,
        models: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        loaded_models: Vec<String>,
    },
    ModelArtifact {
        store: ModelStore,
        model: String,
    },
    /// Configuration only; never proof that a tool was invoked. Remote servers report a host,
    /// never a URL, because MCP URLs often carry tokens in the path or query.
    McpServer {
        client: McpClient,
        server_name: String,
        transport: McpTransport,
        package: Option<String>,
        remote_host: Option<Hostname>,
    },
}

/// What the scanner may report, issued by the Tally server it uploads to. The scanner keeps
/// only matches against these lists; everything else is discarded on the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalHostSignatures {
    pub contract_version: String,
    /// Hex salt for the device key HMAC; derived from the installation key, never the key.
    pub device_salt: String,
    /// UUID namespace for this installation's per-computer source IDs.
    pub source_namespace: Uuid,
    pub signature_versions: LocalHostSignatureVersions,
    pub browser_products: Vec<LocalHostBrowserProduct>,
    pub applications: Vec<LocalHostApplicationSignature>,
    pub extensions: Vec<LocalHostExtensionSignature>,
    pub processes: Vec<LocalHostProcessSignature>,
    pub model_servers: Vec<LocalHostModelServerSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalHostBrowserProduct {
    pub product_id: String,
    pub name: String,
    pub hosts: Vec<LocalHostHostMatcher>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalHostHostMatcher {
    pub host: String,
    /// Also matches subdomains of `host`.
    pub suffix: bool,
}

impl LocalHostHostMatcher {
    #[must_use]
    pub fn matches(&self, host: &str) -> bool {
        host.eq_ignore_ascii_case(&self.host)
            || (self.suffix
                && host.len() > self.host.len()
                && host.as_bytes()[host.len() - self.host.len() - 1] == b'.'
                && host[host.len() - self.host.len()..].eq_ignore_ascii_case(&self.host))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalHostApplicationSignature {
    pub signature_id: String,
    pub name: String,
    /// Exact application names, compared case-insensitively without `.app` or `.exe`.
    pub names: Vec<String>,
    pub bundle_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalHostExtensionSignature {
    pub signature_id: String,
    pub name: String,
    pub hosts: Vec<ExtensionHost>,
    /// Compared case-insensitively.
    pub extension_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalHostProcessSignature {
    /// Exact executable file name. Command lines are never read.
    pub executable: String,
    pub kind: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalHostModelServerSignature {
    pub fingerprint_id: String,
    pub name: String,
    pub port: u16,
    pub probe: LocalHostModelProbe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LocalHostModelProbe {
    /// `GET /api/tags`, listing `models[].name`.
    OllamaTags,
    /// `GET /v1/models`, listing `data[].id` from an object of type `list`.
    OpenaiModels,
}

/// Every source this computer and OS account uploads to has this ID, so a client cannot write
/// into another computer's source.
#[must_use]
pub fn local_host_source_id(namespace: Uuid, device_key: &str, account: &str) -> Uuid {
    Uuid::new_v5(&namespace, format!("{device_key}\0{account}").as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LocalHostContractError {
    #[error("unsupported local-host contract version")]
    UnsupportedVersion,
    #[error("collection time is in the future")]
    FutureCollection,
    #[error("device is invalid: {0}")]
    InvalidDevice(&'static str),
    #[error("account name is invalid")]
    InvalidAccount,
    #[error("signature versions are invalid")]
    InvalidSignatureVersions,
    #[error("too many collectors")]
    TooManyCollectors,
    #[error("collector {index} is invalid or duplicated")]
    InvalidCollector { index: usize },
    #[error("too many records")]
    TooManyRecords,
    #[error("record {index} is invalid: {reason}")]
    InvalidRecord { index: usize, reason: &'static str },
    #[error("record {index} duplicates an earlier record")]
    DuplicateRecord { index: usize },
}

impl LocalHostSnapshot {
    /// What the snapshot found and how complete it was. Equal keys mean nothing changed: the
    /// run, the time and how many items each collector examined (processes come and go every
    /// second) are left out.
    #[must_use]
    pub fn findings_key(&self) -> String {
        let coverage: Vec<_> = self
            .collectors
            .iter()
            .map(|c| (c.kind, &c.scope, c.status))
            .collect();
        serde_json::to_string(&(&self.records, coverage)).unwrap_or_default()
    }

    /// Checks every bound the server enforces before admission.
    ///
    /// # Errors
    ///
    /// Returns the first violated rule. Registry membership of product, signature and
    /// fingerprint IDs is checked separately against the server's registry.
    pub fn validate(&self, now: DateTime<Utc>) -> Result<(), LocalHostContractError> {
        if self.contract_version != LOCAL_HOST_CONTRACT_VERSION {
            return Err(LocalHostContractError::UnsupportedVersion);
        }
        if self.collected_at > now + Duration::minutes(MAX_CLOCK_SKEW_MINUTES) {
            return Err(LocalHostContractError::FutureCollection);
        }
        self.device.validate()?;
        if !text(&self.account.name, 256) {
            return Err(LocalHostContractError::InvalidAccount);
        }
        let versions = &self.signature_versions;
        if ![&versions.registry, &versions.software, &versions.process]
            .into_iter()
            .all(|value| version_text(value))
        {
            return Err(LocalHostContractError::InvalidSignatureVersions);
        }
        if self.collectors.len() > LOCAL_HOST_MAX_COLLECTORS {
            return Err(LocalHostContractError::TooManyCollectors);
        }
        let mut collectors = BTreeSet::new();
        for (index, collector) in self.collectors.iter().enumerate() {
            if !collector.scope.as_deref().is_none_or(slug)
                || !collectors.insert((collector.kind, collector.scope.as_deref()))
            {
                return Err(LocalHostContractError::InvalidCollector { index });
            }
        }
        if self.records.len() > LOCAL_HOST_MAX_RECORDS {
            return Err(LocalHostContractError::TooManyRecords);
        }
        let today = self.collected_at.date_naive();
        let mut seen = BTreeSet::new();
        for (index, record) in self.records.iter().enumerate() {
            record
                .validate(today)
                .map_err(|reason| LocalHostContractError::InvalidRecord { index, reason })?;
            if !seen.insert(record.identity()) {
                return Err(LocalHostContractError::DuplicateRecord { index });
            }
        }
        Ok(())
    }
}

impl LocalHostDevice {
    fn validate(&self) -> Result<(), LocalHostContractError> {
        let key = self.device_key.strip_prefix("lh1_").is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
        if !key {
            return Err(LocalHostContractError::InvalidDevice("device_key"));
        }
        if !text(&self.label, 64) || url_like(&self.label) {
            return Err(LocalHostContractError::InvalidDevice("label"));
        }
        if !self.os_version.as_deref().is_none_or(version_text) {
            return Err(LocalHostContractError::InvalidDevice("os_version"));
        }
        Ok(())
    }
}

impl LocalHostRecord {
    /// Checks one record against the contract, relative to the collection day.
    ///
    /// # Errors
    ///
    /// Returns the name of the first invalid field.
    pub fn validate(&self, today: NaiveDate) -> Result<(), &'static str> {
        match self {
            Self::BrowserAiUse {
                product_id,
                last_active_day,
                active_days_30,
                ..
            } => browser_ai_use(product_id, *last_active_day, *active_days_30, today),
            Self::InstalledApplication {
                signature_id,
                name,
                version,
                publisher,
                bundle_id,
            } => {
                if !signature_key(signature_id) {
                    Err("signature_id")
                } else if !text(name, 256) || url_like(name) {
                    Err("name")
                } else if !version.as_deref().is_none_or(version_text) {
                    Err("version")
                } else if !publisher
                    .as_deref()
                    .is_none_or(|v| text(v, 256) && !url_like(v))
                {
                    Err("publisher")
                } else if !bundle_id.as_deref().is_none_or(token) {
                    Err("bundle_id")
                } else {
                    Ok(())
                }
            }
            Self::Extension {
                extension_id,
                version,
                signature_id,
                ..
            } => {
                if !token(extension_id) {
                    Err("extension_id")
                } else if !version.as_deref().is_none_or(version_text) {
                    Err("version")
                } else if !signature_key(signature_id) {
                    Err("signature_id")
                } else {
                    Ok(())
                }
            }
            Self::RunningProcess { kind, name } => {
                if !slug(kind) {
                    Err("kind")
                } else if !text(name, 128) || url_like(name) {
                    Err("name")
                } else {
                    Ok(())
                }
            }
            Self::ModelServer {
                fingerprint_id,
                port,
                models,
                loaded_models,
            } => {
                if !registry_id(fingerprint_id) {
                    Err("fingerprint_id")
                } else if *port == 0 {
                    Err("port")
                } else if models.len() > LOCAL_HOST_MAX_MODELS_PER_SERVER
                    || !models.iter().all(|model| model_name(model))
                    || models.iter().collect::<BTreeSet<_>>().len() != models.len()
                {
                    Err("models")
                } else if !loaded_models.iter().all(|model| models.contains(model))
                    || loaded_models.iter().collect::<BTreeSet<_>>().len() != loaded_models.len()
                {
                    Err("loaded_models")
                } else {
                    Ok(())
                }
            }
            Self::ModelArtifact { model, .. } => {
                if model_name(model) {
                    Ok(())
                } else {
                    Err("model")
                }
            }
            Self::McpServer {
                server_name,
                transport,
                package,
                remote_host,
                ..
            } => mcp_server(
                server_name,
                *transport,
                package.as_deref(),
                remote_host.as_ref(),
            ),
        }
    }

    /// Records that would describe the same thing twice.
    fn identity(&self) -> String {
        match self {
            Self::BrowserAiUse {
                product_id,
                browser,
                ..
            } => format!("browser:{product_id}:{browser:?}"),
            Self::InstalledApplication {
                signature_id,
                bundle_id,
                name,
                ..
            } => format!("app:{signature_id}:{bundle_id:?}:{name}"),
            Self::Extension {
                host, extension_id, ..
            } => format!("extension:{host:?}:{extension_id}"),
            Self::RunningProcess { kind, name } => format!("process:{kind}:{name}"),
            Self::ModelServer { port, .. } => format!("server:{port}"),
            Self::ModelArtifact { store, model } => format!("artifact:{store:?}:{model}"),
            Self::McpServer {
                client,
                server_name,
                ..
            } => format!("mcp:{client:?}:{server_name}"),
        }
    }
}

fn browser_ai_use(
    product_id: &str,
    last_active_day: NaiveDate,
    active_days_30: u8,
    today: NaiveDate,
) -> Result<(), &'static str> {
    let age = (today - last_active_day).num_days();
    let window = i64::from(LOCAL_HOST_ACTIVE_WINDOW_DAYS);
    if !registry_id(product_id) {
        Err("product_id")
    } else if !(0..LOCAL_HOST_BROWSER_LOOKBACK_DAYS).contains(&age) {
        Err("last_active_day")
    } else if (active_days_30 > 0) != (age < window)
        // Active days fall between the window start and the last active day.
        || i64::from(active_days_30) > (window - age).max(0)
    {
        Err("active_days_30")
    } else {
        Ok(())
    }
}

fn mcp_server(
    server_name: &str,
    transport: McpTransport,
    package: Option<&str>,
    remote_host: Option<&Hostname>,
) -> Result<(), &'static str> {
    if !text(server_name, 128) || url_like(server_name) {
        Err("server_name")
    } else if !package.is_none_or(package_name) {
        Err("package")
    } else if remote_host.is_some_and(|host| {
        transport == McpTransport::Stdio
            || Hostname::parse(host.as_str()).ok().as_ref() != Some(host)
    }) {
        Err("remote_host")
    } else {
        Ok(())
    }
}

fn text(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

/// URL schemes, query strings and fragments have no place in any field.
fn url_like(value: &str) -> bool {
    value.contains("://") || value.contains(['?', '#'])
}

fn charset(value: &str, max: usize, extra: &[u8]) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

/// Signature IDs such as `cursor` or `extension.github.copilot`: no path, scheme, port or
/// query can be expressed.
fn signature_key(value: &str) -> bool {
    !value.starts_with('.')
        && !value.ends_with('.')
        && value.bytes().all(|b| !b.is_ascii_uppercase())
        && charset(value, 128, b"._-")
}

/// Registry entry IDs are namespaced: `app.openai.chatgpt`, `fingerprint.ollama.version_v1`.
fn registry_id(value: &str) -> bool {
    signature_key(value) && value.contains('.')
}

fn slug(value: &str) -> bool {
    charset(value, 64, b"_-") && value.bytes().all(|b| !b.is_ascii_uppercase())
}

fn version_text(value: &str) -> bool {
    charset(value, 128, b"._-+ ()") && !value.trim().is_empty()
}

/// Bundle and extension IDs: `com.example.App`, `publisher.extension`, `{uuid}`, `name@example`.
fn token(value: &str) -> bool {
    charset(value, 128, b"._-@{}")
}

/// Model names may contain `/` (`hf.co/org/model:Q4_K_M`) but never a scheme or query.
fn model_name(value: &str) -> bool {
    charset(value, 128, b"._-:/@+") && !url_like(value)
}

/// `npm`, `PyPI` or OCI package names, or a command basename. Spaces and `=` are rejected so
/// arguments such as `--api-key=...` cannot be carried.
fn package_name(value: &str) -> bool {
    charset(value, 256, b"._-:/@+") && !url_like(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        "2026-11-12T10:00:00Z".parse().unwrap()
    }

    fn day(value: &str) -> NaiveDate {
        value.parse().unwrap()
    }

    fn browser(product_id: &str, last_active_day: &str, active_days_30: u8) -> LocalHostRecord {
        LocalHostRecord::BrowserAiUse {
            product_id: product_id.into(),
            browser: BrowserFamily::Edge,
            last_active_day: day(last_active_day),
            active_days_30,
        }
    }

    fn snapshot(records: Vec<LocalHostRecord>) -> LocalHostSnapshot {
        LocalHostSnapshot {
            contract_version: LOCAL_HOST_CONTRACT_VERSION.into(),
            run_id: Uuid::nil(),
            collected_at: now(),
            mode: LocalHostScanMode::Initial,
            device: LocalHostDevice {
                device_key: format!("lh1_{}", "a1".repeat(32)),
                label: "Build laptop".into(),
                os: LocalHostOs::Windows,
                os_version: Some("11 (26100)".into()),
            },
            account: LocalHostAccount {
                name: r"AzureAD\jdoe@example.com".into(),
                kind: LocalHostAccountKind::Person,
            },
            signature_versions: LocalHostSignatureVersions {
                registry: "2026.11.1".into(),
                software: "tally-software-signatures-2026.10.28".into(),
                process: "tally-process-signatures-2026.10.28".into(),
            },
            collectors: vec![
                LocalHostCollector {
                    kind: LocalHostCollectorKind::BrowserHistory,
                    scope: Some("edge".into()),
                    status: SnapshotCollectionStatus::Complete,
                    examined: 1,
                },
                LocalHostCollector {
                    kind: LocalHostCollectorKind::BrowserHistory,
                    scope: Some("safari".into()),
                    status: SnapshotCollectionStatus::AccessDenied,
                    examined: 0,
                },
            ],
            records,
        }
    }

    fn valid_records() -> Vec<LocalHostRecord> {
        vec![
            browser("app.openai.chatgpt", "2026-11-12", 18),
            browser("app.anthropic.claude", "2026-09-01", 0),
            LocalHostRecord::InstalledApplication {
                signature_id: "cursor".into(),
                name: "Cursor".into(),
                version: Some("2.1.4".into()),
                publisher: Some("Anysphere".into()),
                bundle_id: Some("com.todesktop.230313mzl4w4u92".into()),
            },
            LocalHostRecord::Extension {
                host: ExtensionHost::Vscode,
                extension_id: "github.copilot".into(),
                version: Some("1.250.0".into()),
                signature_id: "extension.github.copilot".into(),
            },
            LocalHostRecord::RunningProcess {
                kind: "agent".into(),
                name: "Claude Code".into(),
            },
            LocalHostRecord::ModelServer {
                fingerprint_id: "fingerprint.ollama.version_v1".into(),
                port: 11434,
                models: vec!["llama3.1:8b".into(), "hf.co/org/model:Q4_K_M".into()],
                loaded_models: vec!["llama3.1:8b".into()],
            },
            LocalHostRecord::ModelArtifact {
                store: ModelStore::HuggingFace,
                model: "meta-llama/Llama-3.2-1B".into(),
            },
            LocalHostRecord::McpServer {
                client: McpClient::Cursor,
                server_name: "github".into(),
                transport: McpTransport::Http,
                package: None,
                remote_host: Some(Hostname::parse("api.githubcopilot.com").unwrap()),
            },
            LocalHostRecord::McpServer {
                client: McpClient::ClaudeDesktop,
                server_name: "filesystem".into(),
                transport: McpTransport::Stdio,
                package: Some("@modelcontextprotocol/server-filesystem".into()),
                remote_host: None,
            },
        ]
    }

    fn record_error(record: LocalHostRecord) -> &'static str {
        match snapshot(vec![record]).validate(now()) {
            Err(LocalHostContractError::InvalidRecord { reason, .. }) => reason,
            other => panic!("expected a record error, got {other:?}"),
        }
    }

    #[test]
    fn a_complete_snapshot_is_valid_and_carries_no_url_shaped_value() {
        let snapshot = snapshot(valid_records());
        assert_eq!(snapshot.validate(now()), Ok(()));
        let wire = serde_json::to_string(&snapshot).unwrap();
        assert!(!wire.contains("://") && !wire.contains('?') && !wire.contains('#'));
        let back: LocalHostSnapshot = serde_json::from_str(&wire).unwrap();
        assert_eq!(back, snapshot);
    }

    #[test]
    fn fields_that_could_carry_history_or_secrets_are_rejected_on_the_wire() {
        let mut wire = serde_json::to_value(snapshot(valid_records())).unwrap();
        for (field, value) in [
            ("url", "https://chatgpt.com/c/abc"),
            ("title", "Quarterly layoffs plan"),
            ("visit_count", "412"),
            ("profile", "Jane Doe"),
        ] {
            wire["records"][0][field] = value.into();
            assert!(serde_json::from_value::<LocalHostSnapshot>(wire.clone()).is_err());
            wire["records"][0].as_object_mut().unwrap().remove(field);
        }
        for field in ["args", "env", "headers", "url"] {
            wire["records"][7][field] = serde_json::json!(["--token=secret"]);
            assert!(serde_json::from_value::<LocalHostSnapshot>(wire.clone()).is_err());
            wire["records"][7].as_object_mut().unwrap().remove(field);
        }
        wire["machine_id"] = "4c4c4544-0042".into();
        assert!(serde_json::from_value::<LocalHostSnapshot>(wire).is_err());
    }

    #[test]
    fn browser_products_must_be_registry_ids_not_hosts_or_urls() {
        for product_id in [
            "https://chatgpt.com/c/abc",
            "chatgpt.com/c/abc",
            "chatgpt.com:443",
            "app.openai.chatgpt?q=1",
            "App.OpenAI.ChatGPT",
            "chatgpt",
            "",
        ] {
            assert_eq!(
                record_error(browser(product_id, "2026-11-12", 1)),
                "product_id",
                "{product_id}"
            );
        }
    }

    #[test]
    fn browser_activity_is_day_granular_bounded_and_consistent() {
        assert_eq!(
            record_error(browser("app.openai.chatgpt", "2026-11-13", 1)),
            "last_active_day"
        );
        assert_eq!(
            record_error(browser("app.openai.chatgpt", "2026-08-14", 0)),
            "last_active_day"
        );
        assert_eq!(
            record_error(browser("app.openai.chatgpt", "2026-11-12", 31)),
            "active_days_30"
        );
        assert_eq!(
            record_error(browser("app.openai.chatgpt", "2026-11-12", 0)),
            "active_days_30"
        );
        assert_eq!(
            record_error(browser("app.openai.chatgpt", "2026-09-01", 3)),
            "active_days_30"
        );
        assert_eq!(
            record_error(browser("app.openai.chatgpt", "2026-10-20", 8)),
            "active_days_30"
        );
        let edges = snapshot(vec![
            browser("app.openai.chatgpt", "2026-08-15", 0),
            browser("app.anthropic.claude", "2026-10-20", 7),
            browser("app.google.gemini", "2026-11-12", 30),
        ]);
        assert_eq!(edges.validate(now()), Ok(()));
    }

    #[test]
    fn mcp_records_cannot_carry_arguments_urls_or_tokens() {
        let mcp = |package: Option<&str>, transport, remote_host: Option<&str>| {
            LocalHostRecord::McpServer {
                client: McpClient::Vscode,
                server_name: "search".into(),
                transport,
                package: package.map(Into::into),
                remote_host: remote_host.map(|host| Hostname::parse(host).unwrap()),
            }
        };
        for package in [
            "server --api-key=sk-123",
            "--token=abc",
            "https://mcp.example.com/sse?key=abc",
            "npx -y @scope/server",
        ] {
            assert_eq!(
                record_error(mcp(Some(package), McpTransport::Stdio, None)),
                "package",
                "{package}"
            );
        }
        assert_eq!(
            record_error(mcp(None, McpTransport::Stdio, Some("mcp.example.com"))),
            "remote_host"
        );
        let raw: Hostname =
            serde_json::from_value(serde_json::json!("mcp.example.com/sse?key=abc")).unwrap();
        assert_eq!(
            record_error(LocalHostRecord::McpServer {
                client: McpClient::Cursor,
                server_name: "search".into(),
                transport: McpTransport::Sse,
                package: None,
                remote_host: Some(raw),
            }),
            "remote_host"
        );
    }

    #[test]
    fn free_text_fields_reject_urls() {
        assert_eq!(
            record_error(LocalHostRecord::RunningProcess {
                kind: "agent".into(),
                name: "https://evil.example/?q=history".into(),
            }),
            "name"
        );
        assert_eq!(
            record_error(LocalHostRecord::ModelArtifact {
                store: ModelStore::Ollama,
                model: "https://huggingface.co/org/model".into(),
            }),
            "model"
        );
        let mut snapshot = snapshot(Vec::new());
        snapshot.device.label = "https://example.com/history".into();
        assert_eq!(
            snapshot.validate(now()),
            Err(LocalHostContractError::InvalidDevice("label"))
        );
    }

    #[test]
    fn a_loaded_model_must_be_one_the_server_lists() {
        assert_eq!(
            record_error(LocalHostRecord::ModelServer {
                fingerprint_id: "fingerprint.ollama.version_v1".into(),
                port: 11434,
                models: vec!["llama3.1:8b".into()],
                loaded_models: vec!["mistral:7b".into()],
            }),
            "loaded_models"
        );
    }

    #[test]
    fn identity_bounds_and_duplicates_are_enforced() {
        let mut bad_key = snapshot(Vec::new());
        bad_key.device.device_key = "lh1_4C4C4544-0042-3510-8052-B4C04F313233".into();
        assert_eq!(
            bad_key.validate(now()),
            Err(LocalHostContractError::InvalidDevice("device_key"))
        );

        let mut future = snapshot(Vec::new());
        future.collected_at = now() + Duration::minutes(6);
        assert_eq!(
            future.validate(now()),
            Err(LocalHostContractError::FutureCollection)
        );

        let mut version = snapshot(Vec::new());
        version.contract_version = "local-host/2".into();
        assert_eq!(
            version.validate(now()),
            Err(LocalHostContractError::UnsupportedVersion)
        );

        let duplicate = snapshot(vec![
            browser("app.openai.chatgpt", "2026-11-12", 2),
            browser("app.openai.chatgpt", "2026-11-11", 1),
        ]);
        assert_eq!(
            duplicate.validate(now()),
            Err(LocalHostContractError::DuplicateRecord { index: 1 })
        );

        let mut collectors = snapshot(Vec::new());
        collectors.collectors.push(collectors.collectors[0].clone());
        assert_eq!(
            collectors.validate(now()),
            Err(LocalHostContractError::InvalidCollector { index: 2 })
        );

        let many = snapshot(
            (0..=LOCAL_HOST_MAX_RECORDS)
                .map(|i| LocalHostRecord::ModelArtifact {
                    store: ModelStore::Ollama,
                    model: format!("model-{i}"),
                })
                .collect(),
        );
        assert_eq!(
            many.validate(now()),
            Err(LocalHostContractError::TooManyRecords)
        );
    }
}
