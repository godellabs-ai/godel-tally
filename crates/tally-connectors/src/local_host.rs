//! Local-host scanner snapshots (`tally scan`). The snapshot is validated against the
//! upload contract and normalized into the same evidence shapes as other sources:
//! installation (MDM software), process signatures, MCP configuration and model servers.
//!
//! Browser AI use never becomes an event. [`browser_observations`] builds in-memory
//! observations that the caller projects straight into inventory.
use chrono::{DateTime, NaiveTime, Utc};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tally_core::{
    BrowserFamily, ConnectorRef, DigestAlgorithm, EvidenceReceipt, ExtensionHost,
    IdentityAuthority, IdentityObservation, IdentitySubjectKind, LocalHostAccountKind,
    LocalHostExtensionSignature, LocalHostModelProbe, LocalHostModelServerSignature,
    LocalHostProcessSignature, LocalHostRecord, LocalHostSnapshot, McpEvidence, McpObservation,
    ModelStore, Observation, ObservationKind, SoftwareObservation, valid_mcp_identifier,
};
use uuid::Uuid;

use crate::{
    ConnectorDescriptor, ConnectorTransport, ObservationBatch, RedactionProof, ReplayCapability,
    VendorImportConfig, VendorImportError, VendorImportOutcome, VendorImportStats,
};

pub const CONNECTOR_TYPE: &str = "local_host_v1";
const SOURCE_LINEAGE: &str = "local_host_scan";

#[must_use]
pub fn descriptor() -> ConnectorDescriptor {
    ConnectorDescriptor {
        connector_type: CONNECTOR_TYPE.into(),
        display_name: "This computer".into(),
        implementation_version: env!("CARGO_PKG_VERSION").into(),
        source_vendor: "Gödel Labs".into(),
        source_product: "Tally local-host scanner".into(),
        record_variants: vec!["local-host/1 snapshot".into()],
        transport: ConnectorTransport::Push,
        required_permissions: vec![
            "Runs as the signed-in OS account and reads only that account's files".into(),
        ],
        requested_fields: vec![
            "AI products by browser and active day; AI apps, extensions, processes, model servers, model files and MCP configuration".into(),
        ],
        prohibited_fields: vec![
            "URLs, page titles, visit times, profile names, command lines, MCP arguments, environment variables, credentials".into(),
        ],
        cursor_semantics: "one snapshot per scan; the newest snapshot describes the computer".into(),
        replay_capability: ReplayCapability::SourceManagedRetry,
        health_capabilities: vec!["last scan and per-collector coverage".into()],
        coverage_capabilities: vec!["browsers, applications, extensions, processes, model servers and MCP clients".into()],
        privacy_contract: "Browser history is reduced on the computer to registry products and active days and is never stored as events. Other evidence is bounded metadata.".into(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtensionCatalog {
    version: String,
    rules: Vec<ExtensionRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtensionRule {
    id: String,
    name: String,
    hosts: Vec<ExtensionHost>,
    extension_ids: Vec<String>,
}

fn extension_catalog() -> &'static ExtensionCatalog {
    static CATALOG: std::sync::OnceLock<ExtensionCatalog> = std::sync::OnceLock::new();
    CATALOG.get_or_init(|| {
        serde_json::from_str(include_str!(
            "../../../registry-data/extension-signatures.json"
        ))
        .expect("embedded extension signatures validated by tests")
    })
}

/// The surface a product is shown under, from its signature: `software:<id>` names an
/// application or extension rule. An extension only for browsers is browser AI; one for editors
/// is a coding assistant. `None` for anything else.
#[must_use]
pub fn product_category(product: &str) -> Option<crate::SoftwareCategory> {
    let id = product.strip_prefix("software:")?;
    if let Some(rule) = extension_catalog().rules.iter().find(|rule| rule.id == id) {
        let browser = rule.hosts.iter().all(|host| {
            matches!(
                host,
                ExtensionHost::Chrome
                    | ExtensionHost::Edge
                    | ExtensionHost::Brave
                    | ExtensionHost::Firefox
            )
        });
        return Some(if browser {
            crate::SoftwareCategory::Browser
        } else {
            crate::SoftwareCategory::Coding
        });
    }
    crate::software_rules()
        .iter()
        .find(|rule| rule.id == id)
        .map(|rule| rule.category)
}

#[must_use]
pub fn extension_signature_version() -> &'static str {
    &extension_catalog().version
}

#[must_use]
pub fn extension_signatures() -> Vec<LocalHostExtensionSignature> {
    extension_catalog()
        .rules
        .iter()
        .map(|rule| LocalHostExtensionSignature {
            signature_id: rule.id.clone(),
            name: rule.name.clone(),
            hosts: rule.hosts.clone(),
            extension_ids: rule.extension_ids.clone(),
        })
        .collect()
}

pub const PROCESS_SIGNATURE_VERSION: &str = "tally-local-process-signatures-2026.12.08";

/// Exact executable names. macOS app executables keep their capitalization, which
/// distinguishes Claude Desktop (`Claude`) from Claude Code (`claude`).
#[must_use]
pub fn process_signatures() -> Vec<LocalHostProcessSignature> {
    [
        ("claude", "agent", "Claude Code"),
        ("Claude", "agent", "Claude Desktop"),
        ("codex", "agent", "Codex"),
        ("cursor", "agent", "Cursor"),
        ("Cursor", "agent", "Cursor"),
        ("windsurf", "agent", "Windsurf"),
        ("Windsurf", "agent", "Windsurf"),
        ("aider", "agent", "Aider"),
        ("antigravity", "agent", "Google Antigravity"),
        ("Antigravity", "agent", "Google Antigravity"),
        ("kiro", "agent", "Kiro"),
        ("Kiro", "agent", "Kiro"),
        ("trae", "agent", "Trae"),
        ("Trae", "agent", "Trae"),
        ("zed", "agent", "Zed"),
        ("Zed", "agent", "Zed"),
        ("opencode", "agent", "opencode"),
        ("cursor-agent", "agent", "Cursor Agent CLI"),
        ("gemini", "agent", "Gemini CLI"),
        ("copilot", "agent", "GitHub Copilot CLI"),
        ("ChatGPT", "agent", "ChatGPT desktop"),
        ("goose", "agent", "Goose"),
        // Confirmed on macOS 27: the renamed app runs as `Electron` with named helpers.
        ("Antigravity IDE", "agent", "Google Antigravity"),
        ("Antigravity IDE Helper", "agent", "Google Antigravity"),
        (
            "Antigravity IDE Helper (Renderer)",
            "agent",
            "Google Antigravity",
        ),
        ("antigravity-ide", "agent", "Google Antigravity"),
        ("Codex", "agent", "Codex"),
        ("ChatGPT Atlas", "agent", "ChatGPT Atlas"),
        ("Comet", "agent", "Perplexity Comet"),
        ("Perplexity", "agent", "Perplexity"),
        ("Goose", "agent", "Goose"),
        ("kiro-cli", "agent", "Kiro"),
        ("qwen", "agent", "Qwen Code"),
        ("crush", "agent", "Crush"),
        ("plandex", "agent", "Plandex"),
        ("openhands", "agent", "OpenHands"),
        ("ollama", "model_runtime", "Ollama"),
        ("Ollama", "model_runtime", "Ollama"),
        ("llama-server", "model_runtime", "llama.cpp server"),
        ("llama-cli", "model_runtime", "llama.cpp server"),
        ("lm-studio", "model_runtime", "LM Studio"),
        ("LM Studio", "model_runtime", "LM Studio"),
        ("lms", "model_runtime", "LM Studio"),
        ("Jan", "model_runtime", "Jan"),
        ("jan", "model_runtime", "Jan"),
        ("Msty", "model_runtime", "Msty"),
        ("GPT4All", "model_runtime", "GPT4All"),
        ("gpt4all", "model_runtime", "GPT4All"),
        ("AnythingLLM", "model_runtime", "AnythingLLM"),
        ("koboldcpp", "model_runtime", "KoboldCpp"),
        ("local-ai", "model_runtime", "LocalAI"),
        ("vllm", "model_runtime", "vLLM"),
        ("mlx_lm.server", "model_runtime", "MLX LM server"),
    ]
    .into_iter()
    .map(|(executable, kind, name)| LocalHostProcessSignature {
        executable: executable.into(),
        kind: kind.into(),
        name: name.into(),
    })
    .collect()
}

#[must_use]
pub fn model_server_signatures() -> Vec<LocalHostModelServerSignature> {
    [
        (
            "fingerprint.ollama.version_v1",
            "Ollama",
            11434,
            LocalHostModelProbe::OllamaTags,
        ),
        (
            "fingerprint.openai_compatible.models_v1",
            "LM Studio",
            1234,
            LocalHostModelProbe::OpenaiModels,
        ),
        (
            "fingerprint.vllm.version_v1",
            "vLLM",
            8000,
            LocalHostModelProbe::OpenaiModels,
        ),
        (
            "fingerprint.openai_compatible.models_v1",
            "llama.cpp server",
            8080,
            LocalHostModelProbe::OpenaiModels,
        ),
    ]
    .into_iter()
    .map(
        |(fingerprint_id, name, port, probe)| LocalHostModelServerSignature {
            fingerprint_id: fingerprint_id.into(),
            name: name.into(),
            port,
            probe,
        },
    )
    .collect()
}

fn model_server_name(fingerprint_id: &str, port: u16) -> String {
    model_server_signatures()
        .into_iter()
        .find(|s| s.fingerprint_id == fingerprint_id && s.port == port)
        .map_or_else(|| format!("Local model server :{port}"), |s| s.name)
}

/// Parses and validates a snapshot.
///
/// # Errors
///
/// Returns an error for malformed JSON, unknown fields or any contract violation.
pub fn parse_snapshot(
    input: &[u8],
    received_at: DateTime<Utc>,
) -> Result<LocalHostSnapshot, VendorImportError> {
    if input.len() > crate::MAX_IMPORT_BYTES {
        return Err(VendorImportError::ImportTooLarge(input.len()));
    }
    let snapshot: LocalHostSnapshot =
        serde_json::from_slice(input).map_err(|_| VendorImportError::MalformedRecord { row: 1 })?;
    snapshot
        .validate(received_at)
        .map_err(|_| VendorImportError::InvalidField {
            row: 1,
            field: "local_host_snapshot",
        })?;
    Ok(snapshot)
}

/// Normalizes every record except browser AI use, plus one record for the computer itself.
///
/// # Errors
///
/// Returns an error when the snapshot is invalid or cannot be serialized canonically.
#[allow(clippy::too_many_lines)] // One arm per record type keeps each evidence shape visible.
pub fn import_local_host_json(
    input: &[u8],
    config: &VendorImportConfig,
) -> Result<VendorImportOutcome, VendorImportError> {
    let snapshot = parse_snapshot(input, config.received_at)?;
    let base = base(&snapshot, config);
    let mut observations = vec![device(&snapshot, &base, config)?];
    let mut browser = 0_u64;
    for record in &snapshot.records {
        match record {
            LocalHostRecord::BrowserAiUse { .. } => browser += 1,
            LocalHostRecord::InstalledApplication { .. }
            | LocalHostRecord::Extension { .. }
            | LocalHostRecord::ModelArtifact { .. } => {
                observations.push(software(&snapshot, &base, record, config)?);
            }
            LocalHostRecord::RunningProcess { kind, name } => {
                let mut o = with_id(&base, ObservationKind::ProcessStart, record, config)?;
                o.agent.key = Some(config.pseudonymization_key.pseudonym_exact(
                    "local_host_process",
                    &format!("{}:{kind}:{name}", snapshot.device.device_key),
                ));
                o.agent.kind = Some(kind.clone());
                o.agent.name = Some(name.clone());
                o.agent.state = Some("running".into());
                o.agent.attribution_confidence = Some("source_reported".into());
                o.agent.attribution_basis = Some(format!(
                    "{PROCESS_SIGNATURE_VERSION}: executable name of a process running under this account at scan time; a running process does not establish AI usage"
                ));
                observations.push(o);
            }
            LocalHostRecord::ModelServer {
                fingerprint_id,
                port,
                models,
                loaded_models,
            } => {
                let server = model_server_name(fingerprint_id, *port);
                // The server itself answered, so it is running. Each model it lists is only
                // available, unless the server reported it loaded.
                let entries =
                    std::iter::once((None, "running")).chain(models.iter().map(|model| {
                        (
                            Some(model),
                            if loaded_models.contains(model) {
                                "running"
                            } else {
                                "available"
                            },
                        )
                    }));
                for (model, state) in entries {
                    let mut o = with_id(
                        &base,
                        ObservationKind::ScanFingerprint,
                        &(record, model),
                        config,
                    )?;
                    o.agent.key = Some(config.pseudonymization_key.pseudonym_exact(
                        "local_host_model_server",
                        &format!(
                            "{}:{port}:{}",
                            snapshot.device.device_key,
                            model.map_or("", String::as_str)
                        ),
                    ));
                    o.agent.kind = Some(
                        if model.is_some() {
                            "local_model"
                        } else {
                            "model_server"
                        }
                        .into(),
                    );
                    o.agent.name = Some(model.map_or_else(
                        || format!("{server} server"),
                        |model| format!("{model} · {server}"),
                    ));
                    o.agent.platform = Some(server.clone());
                    o.agent.state = Some(state.into());
                    o.agent.attribution_confidence = Some("source_reported".into());
                    o.agent.attribution_basis = Some(match (model, state) {
                        (None, _) => format!(
                            "{fingerprint_id}: a server answered on loopback port {port} at scan time; no prompt was sent"
                        ),
                        (Some(_), "running") => format!(
                            "{fingerprint_id}: the server on port {port} reported this model loaded in memory at scan time; no prompt was sent"
                        ),
                        (Some(_), _) => format!(
                            "{fingerprint_id}: the server on port {port} lists this model as available; it was not loaded at scan time"
                        ),
                    });
                    o.service.declared_model_id = None;
                    observations.push(o);
                }
            }
            LocalHostRecord::McpServer {
                server_name,
                package,
                remote_host,
                ..
            } => {
                let mut o = with_id(&base, ObservationKind::AgentActivity, record, config)?;
                let entry = package
                    .as_deref()
                    .and_then(crate::mcp::match_image)
                    .or_else(|| {
                        remote_host.as_ref().and_then(|host| {
                            url::Url::parse(&format!("https://{}/", host.as_str()))
                                .ok()
                                .and_then(|url| crate::mcp::match_endpoint(&url))
                        })
                    });
                let scoped = remote_host
                    .as_ref()
                    .map(|host| host.as_str().to_owned())
                    .or_else(|| package.clone())
                    .unwrap_or_else(|| server_name.clone());
                o.mcp = Some(McpObservation {
                    server_key: entry.map_or_else(
                        || {
                            config.pseudonymization_key.pseudonym_exact(
                                "mcp_server",
                                &format!("{SOURCE_LINEAGE}:{scoped}"),
                            )
                        },
                        |entry| entry.id.clone(),
                    ),
                    server_name: entry
                        .map_or_else(|| mcp_display_name(server_name), |entry| entry.name.clone()),
                    catalog_id: entry.map(|entry| entry.id.clone()),
                    evidence: McpEvidence::Configuration,
                    method: None,
                    tool_name: None,
                });
                o.agent.kind = Some("mcp_config".into());
                observations.push(o);
            }
        }
    }
    let records_read = snapshot.records.len() as u64;
    Ok(VendorImportOutcome {
        batch: ObservationBatch::build(observations, config.checkpoint.clone())?,
        stats: VendorImportStats {
            records_read,
            accepted: records_read - browser,
            // Browser AI use is admitted as inventory by the caller, not as observations.
            ignored: browser,
            rejected: 0,
        },
        redaction: RedactionProof {
            connector_type: CONNECTOR_TYPE.into(),
            pseudonymization: "installation-local HMAC-SHA256 for the device key, account and private server identifiers".into(),
            discarded_fields: vec![
                "browser history reduced on the device; browser AI use kept as inventory only, never as events".into(),
            ],
            source_bytes_retained: false,
        },
    })
}

/// Browser AI use as in-memory observations for inventory projection only. They are never
/// appended to the event store.
///
/// # Errors
///
/// Returns an error when the snapshot is invalid.
pub fn browser_observations(
    snapshot: &LocalHostSnapshot,
    config: &VendorImportConfig,
) -> Result<Vec<Observation>, VendorImportError> {
    let base = base(snapshot, config);
    let mut out = Vec::new();
    for record in &snapshot.records {
        if let LocalHostRecord::BrowserAiUse {
            product_id,
            browser,
            last_active_day,
            ..
        } = record
        {
            let mut o = with_id(&base, ObservationKind::HttpMetadata, record, config)?;
            let noon =
                last_active_day.and_time(NaiveTime::from_hms_opt(12, 0, 0).unwrap_or_default());
            o.observed_at = noon.and_utc().min(snapshot.collected_at);
            o.service.vendor_application_id = Some(product_id.clone());
            o.agent.platform = Some(browser_label(*browser).into());
            o.agent.attribution_confidence = Some("source_reported".into());
            o.agent.attribution_basis = Some(
                "Browser history on this computer, reduced on the device to the day of the latest visit; a visit is not a prompt or request".into(),
            );
            out.push(o);
        }
    }
    Ok(out)
}

fn base(snapshot: &LocalHostSnapshot, config: &VendorImportConfig) -> Observation {
    let mut o = Observation::new(
        config.installation_id,
        snapshot.collected_at,
        ConnectorRef {
            instance_id: config.connector_instance_id,
            connector_type: CONNECTOR_TYPE.into(),
            implementation_version: config.implementation_version.clone(),
            source_lineage_id: Some(SOURCE_LINEAGE.into()),
        },
        ObservationKind::NetworkMapping,
        EvidenceReceipt::RecordDigest {
            algorithm: DigestAlgorithm::Sha256,
            digest: String::new(),
        },
    );
    o.received_at = config.received_at;
    o.actor.device_key = Some(
        config
            .pseudonymization_key
            .pseudonym_exact("local_host_device", &snapshot.device.device_key),
    );
    o.actor.hostname = Some(snapshot.device.label.clone());
    o.inventory.device_key_kind = Some(tally_core::DeviceIdentifierKind::SourceNative);
    o.inventory.display_name = Some(snapshot.device.label.clone());
    o.inventory.os = Some(
        match snapshot.device.os {
            tally_core::LocalHostOs::Linux => "Linux",
            tally_core::LocalHostOs::Macos => "macOS",
            tally_core::LocalHostOs::Windows => "Windows",
        }
        .to_owned()
            + &snapshot
                .device
                .os_version
                .as_deref()
                .map(|v| format!(" {v}"))
                .unwrap_or_default(),
    );
    if snapshot.account.kind == LocalHostAccountKind::Person {
        o.actor.identity = Some(IdentityObservation {
            subject_key: config.pseudonymization_key.pseudonym_exact(
                "local_host_account",
                &format!("{}:{}", snapshot.device.device_key, snapshot.account.name),
            ),
            email: crate::vendor::recognized_email(
                snapshot
                    .account
                    .name
                    .rsplit('\\')
                    .next()
                    .unwrap_or(&snapshot.account.name),
            ),
            source_subject: Some(snapshot.account.name.clone()),
            source_subject_kind: Some(IdentitySubjectKind::UserName),
            authority: Some(IdentityAuthority::SourceNative),
            directory_key: None,
            application_key: None,
            display_label: None,
        });
    }
    o
}

fn device(
    snapshot: &LocalHostSnapshot,
    base: &Observation,
    config: &VendorImportConfig,
) -> Result<Observation, VendorImportError> {
    let mut o = with_id(
        base,
        ObservationKind::NetworkMapping,
        &("device", &snapshot.collectors),
        config,
    )?;
    o.inventory.snapshot_at = Some(snapshot.collected_at);
    Ok(o)
}

fn software(
    snapshot: &LocalHostSnapshot,
    base: &Observation,
    record: &LocalHostRecord,
    config: &VendorImportConfig,
) -> Result<Observation, VendorImportError> {
    let (identity, name, version, bundle_id, signature_id, signature_version, basis) = match record
    {
        LocalHostRecord::InstalledApplication {
            signature_id,
            name,
            version,
            bundle_id,
            ..
        } => (
            format!(
                "app:{signature_id}:{}",
                bundle_id.as_deref().unwrap_or(name)
            ),
            name.clone(),
            version.clone(),
            bundle_id.clone(),
            signature_id.clone(),
            snapshot.signature_versions.software.clone(),
            if bundle_id.is_some() {
                "bundle_identifier"
            } else {
                "application_name"
            },
        ),
        LocalHostRecord::Extension {
            host,
            extension_id,
            version,
            signature_id,
        } => (
            format!("extension:{host:?}:{extension_id}"),
            format!(
                "{} ({} extension)",
                extension_name(signature_id),
                host.label()
            ),
            version.clone(),
            Some(extension_id.clone()),
            signature_id.clone(),
            extension_signature_version().to_owned(),
            "extension_id",
        ),
        LocalHostRecord::ModelArtifact { store, model } => (
            format!("model:{store:?}:{model}"),
            format!("{model} ({} model files)", store.label()),
            None,
            None,
            format!("model_artifact.{}", store_slug(*store)),
            "local-host/1".to_owned(),
            "model_artifact",
        ),
        _ => return Err(VendorImportError::Serialization),
    };
    let mut o = with_id(base, ObservationKind::SoftwareInventory, record, config)?;
    let key = config.pseudonymization_key.pseudonym_exact(
        "local_host_software",
        &format!("{}:{identity}", snapshot.device.device_key),
    );
    o.software = Some(SoftwareObservation {
        key,
        source_id: identity,
        name,
        version,
        publisher: None,
        bundle_id,
        signature_id,
        signature_version,
        match_basis: basis.into(),
        reported_at: Some(snapshot.collected_at),
    });
    Ok(o)
}

/// Observation IDs are content addressed per scan, so retrying an upload is idempotent.
/// A configured MCP server's name as an identifier: "google calendar" becomes
/// "google-calendar". Only a name with nothing usable left gets the generic label.
fn mcp_display_name(name: &str) -> String {
    if valid_mcp_identifier(name) {
        return name.to_owned();
    }
    let mut slug = String::new();
    for c in name.trim().chars() {
        if c.is_ascii_alphanumeric() || "_.".contains(c) {
            slug.push(c);
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_end_matches('-');
    if valid_mcp_identifier(slug) {
        slug.to_owned()
    } else {
        "Uncatalogued MCP server".into()
    }
}

fn with_id(
    base: &Observation,
    kind: ObservationKind,
    record: &impl serde::Serialize,
    config: &VendorImportConfig,
) -> Result<Observation, VendorImportError> {
    let digest = hex::encode(Sha256::digest(
        serde_json::to_vec(&(
            "local-host-v1",
            &base.actor.device_key,
            base.observed_at,
            kind,
            record,
        ))
        .map_err(|_| VendorImportError::Serialization)?,
    ));
    let mut o = base.clone();
    o.kind = kind;
    o.observation_id = Uuid::new_v5(&config.connector_instance_id, digest.as_bytes());
    o.source = EvidenceReceipt::RecordDigest {
        algorithm: DigestAlgorithm::Sha256,
        digest,
    };
    Ok(o)
}

fn extension_name(signature_id: &str) -> String {
    extension_catalog()
        .rules
        .iter()
        .find(|rule| rule.id == signature_id)
        .map_or_else(|| signature_id.to_owned(), |rule| rule.name.clone())
}

fn store_slug(store: ModelStore) -> &'static str {
    match store {
        ModelStore::Ollama => "ollama",
        ModelStore::HuggingFace => "hugging_face",
        ModelStore::LmStudio => "lm_studio",
        ModelStore::LlamaCpp => "llama_cpp",
        ModelStore::Gpt4all => "gpt4all",
    }
}

#[must_use]
pub fn browser_label(browser: BrowserFamily) -> &'static str {
    match browser {
        BrowserFamily::Chrome => "Chrome",
        BrowserFamily::Edge => "Edge",
        BrowserFamily::Brave => "Brave",
        BrowserFamily::Arc => "Arc",
        BrowserFamily::Opera => "Opera",
        BrowserFamily::Vivaldi => "Vivaldi",
        BrowserFamily::Chromium => "Chromium",
        BrowserFamily::Firefox => "Firefox",
        BrowserFamily::Safari => "Safari",
        BrowserFamily::Comet => "Comet",
        BrowserFamily::Dia => "Dia",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cursor, PseudonymizationKey};
    use serde_json::json;

    fn config() -> VendorImportConfig {
        VendorImportConfig {
            installation_id: Uuid::from_u128(1),
            connector_instance_id: Uuid::from_u128(2),
            implementation_version: "test".into(),
            source_lineage_id: None,
            received_at: "2026-11-12T10:01:00Z".parse().unwrap(),
            checkpoint: Cursor("scan-1".into()),
            pseudonymization_key: PseudonymizationKey::new(&[7; 32]).unwrap(),
        }
    }

    fn snapshot() -> serde_json::Value {
        json!({
            "contract_version": "local-host/1",
            "run_id": Uuid::nil(),
            "collected_at": "2026-11-12T10:00:00Z",
            "mode": "initial",
            "device": {"device_key": format!("lh1_{}", "ab".repeat(32)), "label": "Build laptop", "os": "linux", "os_version": "24.04"},
            "account": {"name": "jdoe", "kind": "person"},
            "signature_versions": {"registry": "2026.11.1", "software": "2026-10-28.1", "process": "x"},
            "collectors": [{"kind": "browser_history", "scope": "chrome", "status": "complete", "examined": 1}],
            "records": [
                {"type": "browser_ai_use", "product_id": "app.openai.chatgpt", "browser": "chrome", "last_active_day": "2026-11-12", "active_days_30": 4},
                {"type": "installed_application", "signature_id": "cursor", "name": "Cursor", "version": null, "publisher": null, "bundle_id": "cursor"},
                {"type": "extension", "host": "vscode", "extension_id": "github.copilot", "version": "1.2.3", "signature_id": "extension.github.copilot"},
                {"type": "running_process", "kind": "agent", "name": "Claude Code"},
                {"type": "model_server", "fingerprint_id": "fingerprint.ollama.version_v1", "port": 11434, "models": ["llama3.1:8b", "qwen2.5:7b"], "loaded_models": ["qwen2.5:7b"]},
                {"type": "model_artifact", "store": "hugging_face", "model": "meta-llama/Llama-3.2-1B"},
                {"type": "mcp_server", "client": "cursor", "server_name": "files", "transport": "stdio", "package": "@modelcontextprotocol/server-filesystem", "remote_host": null}
            ]
        })
    }

    #[test]
    fn snapshots_normalize_to_existing_evidence_and_browser_use_is_kept_apart() {
        let input = serde_json::to_vec(&snapshot()).unwrap();
        let outcome = import_local_host_json(&input, &config()).unwrap();
        let observations = &outcome.batch.observations;
        let kinds = |kind| observations.iter().filter(|o| o.kind == kind).count();
        assert_eq!(kinds(ObservationKind::NetworkMapping), 1);
        assert_eq!(kinds(ObservationKind::SoftwareInventory), 3);
        assert_eq!(kinds(ObservationKind::ProcessStart), 1);
        assert_eq!(kinds(ObservationKind::ScanFingerprint), 3);
        assert_eq!(kinds(ObservationKind::AgentActivity), 1);
        assert!(
            observations
                .iter()
                .all(|o| o.service.vendor_application_id.is_none())
        );
        let stored = serde_json::to_string(observations).unwrap();
        for absent in ["chatgpt", "lh1_abab", "browser_ai_use"] {
            assert!(!stored.contains(absent), "{absent}");
        }
        let person = observations[0].actor.identity.as_ref().unwrap();
        assert_eq!(person.source_subject.as_deref(), Some("jdoe"));
        let state = |name: &str| {
            observations
                .iter()
                .find(|o| o.agent.name.as_deref() == Some(name))
                .and_then(|o| o.agent.state.as_deref())
        };
        // Listed is only available; running needs the server to report the model loaded.
        assert_eq!(state("llama3.1:8b · Ollama"), Some("available"));
        assert_eq!(state("qwen2.5:7b · Ollama"), Some("running"));
        assert_eq!(state("Ollama server"), Some("running"));
        assert_eq!(state("Claude Code"), Some("running"));

        let parsed = parse_snapshot(&input, config().received_at).unwrap();
        let browser = browser_observations(&parsed, &config()).unwrap();
        assert_eq!(browser.len(), 1);
        assert_eq!(
            browser[0].service.vendor_application_id.as_deref(),
            Some("app.openai.chatgpt")
        );
        assert_eq!(browser[0].agent.platform.as_deref(), Some("Chrome"));
        assert_eq!(browser[0].observed_at, parsed.collected_at);

        let again = import_local_host_json(&input, &config()).unwrap();
        assert_eq!(
            again.batch.receipt.canonical_digest,
            outcome.batch.receipt.canonical_digest
        );
    }

    #[test]
    fn invalid_or_extended_snapshots_are_rejected() {
        let mut extra = snapshot();
        extra["records"][0]["url"] = json!("https://chatgpt.com/c/1");
        let mut future = snapshot();
        future["collected_at"] = json!("2026-11-12T11:00:00Z");
        let mut system = snapshot();
        system["account"]["kind"] = json!("system");
        for (input, ok) in [(extra, false), (future, false), (system, true)] {
            let result = import_local_host_json(&serde_json::to_vec(&input).unwrap(), &config());
            assert_eq!(result.is_ok(), ok);
            if let Ok(outcome) = result {
                assert!(
                    outcome
                        .batch
                        .observations
                        .iter()
                        .all(|o| o.actor.identity.is_none())
                );
            }
        }
    }

    #[test]
    fn embedded_signatures_are_well_formed() {
        let ids = extension_signatures();
        assert!(ids.iter().any(|s| s.extension_ids == ["github.copilot"]));
        for signature in &ids {
            assert!(
                signature
                    .extension_ids
                    .iter()
                    .all(|id| id == &id.to_ascii_lowercase())
            );
        }
        assert_eq!(
            model_server_name("fingerprint.ollama.version_v1", 11434),
            "Ollama"
        );
        assert!(
            process_signatures()
                .iter()
                .any(|s| s.executable == "Claude" && s.name == "Claude Desktop")
        );
        // Issued versions must pass the snapshot contract, which rejects `/` and other URL parts.
        for version in [
            PROCESS_SIGNATURE_VERSION,
            extension_signature_version(),
            crate::software_signature_version(),
        ] {
            assert!(
                version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
                "{version}"
            );
        }
    }

    #[test]
    fn mcp_names_with_spaces_become_identifiers() {
        assert_eq!(mcp_display_name("github"), "github");
        assert_eq!(mcp_display_name("google calendar"), "google-calendar");
        assert_eq!(mcp_display_name("  My  Server! "), "My-Server");
        assert_eq!(mcp_display_name("日本"), "Uncatalogued MCP server");
    }

    #[test]
    fn products_are_grouped_by_what_they_are_for() {
        use crate::SoftwareCategory::{Apps, Browser, Coding, Models};
        let cases = [
            ("software:claude", Some(Apps)),
            ("software:claude-code", Some(Coding)),
            ("software:codex", Some(Coding)),
            ("software:ollama", Some(Models)),
            ("software:lm-studio", Some(Models)),
            ("software:comet", Some(Browser)),
            ("software:extension.anthropic.claude-code", Some(Coding)),
            ("software:extension.anthropic.claude-chrome", Some(Browser)),
            ("software:unknown", None),
            ("claude", None),
        ];
        for (product, want) in cases {
            assert_eq!(product_category(product), want, "{product}");
        }
    }
}
