//! Passive MCP identification and content-free gateway log adapters. No MCP requests are sent.
use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tally_core::{
    ConnectorRef, DigestAlgorithm, EvidenceReceipt, Hostname, IpAddress, McpEvidence, McpMethod,
    McpObservation, Observation, ObservationKind, valid_mcp_identifier,
};
use url::Url;
use uuid::Uuid;

use crate::{
    ConnectorDescriptor, ConnectorTransport, MAX_BATCH_OBSERVATIONS, MAX_IMPORT_BYTES,
    MAX_RECORD_BYTES, ObservationBatch, RedactionProof, ReplayCapability, VendorImportConfig,
    VendorImportError, VendorImportOutcome, VendorImportStats,
};

#[derive(Debug, Deserialize, Serialize)]
pub struct McpCatalog {
    pub version: String,
    pub source_url: String,
    pub source_sha256: String,
    pub popularity_basis: String,
    pub entries: Vec<McpCatalogEntry>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct McpCatalogEntry {
    pub id: String,
    pub name: String,
    pub aliases: Vec<String>,
    pub images: Vec<String>,
    pub endpoints: Vec<McpEndpoint>,
    pub source_url: String,
    pub docker_pulls: u64,
    pub popularity_rank: Option<u16>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct McpEndpoint {
    pub host: String,
    pub path: String,
}

#[must_use]
/// Returns the compiled, reviewed catalog.
/// # Panics
/// Panics only if the checked-in catalog JSON is malformed.
pub fn catalog() -> &'static McpCatalog {
    static CATALOG: OnceLock<McpCatalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        serde_json::from_str(include_str!("../../../registry-data/mcp-catalog.json"))
            .expect("reviewed MCP catalog")
    })
}

/// Only dedicated MCP hostnames qualify for DNS/SNI contact evidence.
#[must_use]
pub fn match_host(host: &str) -> Option<&'static McpCatalogEntry> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if !host.starts_with("mcp.") && !host.contains(".mcp.") {
        return None;
    }
    unique_entry(|entry| entry.endpoints.iter().any(|endpoint| endpoint.host == host))
}

#[must_use]
pub fn match_endpoint(url: &Url) -> Option<&'static McpCatalogEntry> {
    if url.scheme() != "https" || url.port_or_known_default() != Some(443) {
        return None;
    }
    unique_entry(|entry| {
        entry.endpoints.iter().any(|endpoint| {
            Some(endpoint.host.as_str()) == url.host_str()
                && (url.path().trim_end_matches('/') == endpoint.path.trim_end_matches('/')
                    || (endpoint.path != "/"
                        && url
                            .path()
                            .starts_with(&format!("{}/", endpoint.path.trim_end_matches('/')))))
        })
    })
}

#[must_use]
pub fn match_alias(value: &str) -> Option<&'static McpCatalogEntry> {
    let value = value.split('@').next().unwrap_or(value);
    let image = value.rsplit_once(':').map_or(value, |(image, _)| image);
    unique_entry(|entry| {
        entry.id == value
            || entry.aliases.iter().any(|alias| alias == value)
            || entry.images.iter().any(|candidate| candidate == image)
    })
}

#[must_use]
pub fn match_image(value: &str) -> Option<&'static McpCatalogEntry> {
    let value = value.split('@').next().unwrap_or(value);
    let image = value.rsplit_once(':').map_or(value, |(image, _)| image);
    unique_entry(|entry| entry.images.iter().any(|candidate| candidate == image))
}

fn unique_entry(predicate: impl Fn(&McpCatalogEntry) -> bool) -> Option<&'static McpCatalogEntry> {
    let mut entries = catalog().entries.iter().filter(|entry| predicate(entry));
    let first = entries.next()?;
    entries.next().is_none().then_some(first)
}

/// Enrich existing proxy/DNS/EDR evidence. Catalog matches never create tool names.
pub fn enrich(observation: &mut Observation) {
    if observation.mcp.is_some() {
        return;
    }
    let process = matches!(observation.agent.kind.as_deref(), Some("mcp_server"));
    let entry = if let Some(entry) = observation
        .workload
        .runtime_image
        .as_deref()
        .and_then(match_image)
    {
        Some(entry)
    } else if process && observation.agent.platform.as_deref() == Some("endpoint") {
        observation.agent.name.as_deref().and_then(match_alias)
    } else {
        observation
            .destination
            .host
            .as_ref()
            .and_then(|host| match_host(host.as_str()))
    };
    if let Some(entry) = entry {
        observation.mcp = Some(metadata(
            entry,
            if process {
                McpEvidence::ProcessSignature
            } else if observation.kind == ObservationKind::KubernetesResource {
                McpEvidence::Configuration
            } else {
                McpEvidence::CatalogContact
            },
        ));
    } else if process && let Some(key) = &observation.agent.key {
        observation.mcp = Some(McpObservation {
            server_key: if key.len() <= 256
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            {
                key.clone()
            } else {
                format!(
                    "p1_{}",
                    hex::encode(Sha256::digest(format!(
                        "{}:{key}",
                        observation.installation_id
                    )))
                )
            },
            server_name: observation
                .agent
                .name
                .clone()
                .unwrap_or_else(|| "Uncatalogued MCP server".into()),
            evidence: if observation.agent.platform.as_deref() == Some("endpoint") {
                McpEvidence::ProcessSignature
            } else if observation.agent.state.as_deref() == Some("declared")
                || matches!(
                    observation.kind,
                    ObservationKind::SaasCapability
                        | ObservationKind::CloudResource
                        | ObservationKind::KubernetesResource
                )
            {
                McpEvidence::Configuration
            } else {
                McpEvidence::PathHeuristic
            },
            ..McpObservation::default()
        });
    }
}

pub(crate) fn enrich_url(observation: &mut Observation, raw: Option<&str>) {
    let Some(entry) = raw
        .and_then(|value| Url::parse(value).ok())
        .as_ref()
        .and_then(match_endpoint)
    else {
        return;
    };
    observation.mcp = Some(metadata(entry, McpEvidence::CatalogContact));
}

fn metadata(entry: &McpCatalogEntry, evidence: McpEvidence) -> McpObservation {
    McpObservation {
        server_key: entry.id.clone(),
        server_name: entry.name.clone(),
        catalog_id: Some(entry.id.clone()),
        evidence,
        ..McpObservation::default()
    }
}

#[derive(Debug, Clone, Copy)]
pub enum McpSource {
    Cloudflare,
    Kong,
    Mcpx,
    Docker,
}
impl McpSource {
    #[must_use]
    pub const fn connector_type(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare_mcp_portal_v1",
            Self::Kong => "kong_mcp_audit_v1",
            Self::Mcpx => "mcpx_audit_v1",
            Self::Docker => "docker_mcp_inventory_v1",
        }
    }
    #[must_use]
    pub fn descriptor(self) -> ConnectorDescriptor {
        let (vendor, name) = match self {
            Self::Cloudflare => ("Cloudflare", "Cloudflare MCP Portal logs"),
            Self::Kong => ("Kong", "Kong MCP audit logs"),
            Self::Mcpx => ("Lunar.dev", "MCPX audit logs"),
            Self::Docker => ("Docker", "Docker MCP inventory"),
        };
        ConnectorDescriptor {
            connector_type: self.connector_type().into(), display_name: name.into(), implementation_version: env!("CARGO_PKG_VERSION").into(), source_vendor: vendor.into(), source_product: name.into(),
            record_variants: vec![if matches!(self, Self::Docker) { "docker_mcp_inventory_v1 projection" } else { "native JSON or NDJSON export" }.into()],
            transport: ConnectorTransport::Push, required_permissions: vec!["Read existing authorized telemetry; no server credentials or MCP calls".into()],
            requested_fields: vec!["source timestamp, server identity, method and tool identifier when reported".into()],
            prohibited_fields: vec!["arguments, results, schemas, prompts, resources, headers, credentials".into()],
            cursor_semantics: "normalized event digest; overlap replay safe".into(), replay_capability: ReplayCapability::SourceManagedRetry,
            health_capabilities: vec!["source freshness".into()], coverage_capabilities: vec!["MCP server and reported tool metadata".into()],
            privacy_contract: "Retains bounded metadata only. Payloads and source bytes are discarded. Configuration, contact, calls and denied requests remain distinct evidence.".into(),
        }
    }
}

/// Import gateway telemetry through the same digest/replay/privacy boundary as other connectors.
/// # Errors
/// Returns a content-free error for malformed, oversized or invalid metadata.
pub fn import_mcp_json(
    input: &[u8],
    source: McpSource,
    config: &VendorImportConfig,
) -> Result<VendorImportOutcome, VendorImportError> {
    if input.len() > MAX_IMPORT_BYTES {
        return Err(VendorImportError::ImportTooLarge(input.len()));
    }
    let rows: Vec<Value> = if input.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'[') {
        serde_json::from_slice(input).map_err(|_| VendorImportError::MalformedRecord { row: 1 })?
    } else {
        input
            .split(|b| *b == b'\n')
            .filter(|line| !line.iter().all(u8::is_ascii_whitespace))
            .enumerate()
            .map(|(index, line)| {
                if line.len() > MAX_RECORD_BYTES {
                    return Err(VendorImportError::RecordTooLarge { row: index + 1 });
                }
                serde_json::from_slice(line)
                    .map_err(|_| VendorImportError::MalformedRecord { row: index + 1 })
            })
            .collect::<Result<_, _>>()?
    };
    if rows.len() > MAX_BATCH_OBSERVATIONS {
        return Err(crate::AdmissionError::BatchTooLarge(rows.len()).into());
    }
    let records_read = rows.len() as u64;
    let mut observations = Vec::new();
    for (index, row) in rows.into_iter().enumerate() {
        if serde_json::to_vec(&row)
            .map_err(|_| VendorImportError::Serialization)?
            .len()
            > MAX_RECORD_BYTES
        {
            return Err(VendorImportError::RecordTooLarge { row: index + 1 });
        }
        project_row(&row, source, config, index + 1, &mut observations)?;
        if observations.len() > MAX_BATCH_OBSERVATIONS {
            return Err(crate::AdmissionError::BatchTooLarge(observations.len()).into());
        }
    }
    observations.sort_by_key(|o| o.observation_id);
    observations.dedup_by_key(|o| o.observation_id);
    if observations.is_empty() {
        return Err(VendorImportError::NoAcceptedRecords);
    }
    let accepted = observations.len() as u64;
    let batch = ObservationBatch::build(observations, config.checkpoint.clone())?;
    Ok(VendorImportOutcome {
        batch,
        stats: VendorImportStats {
            records_read,
            accepted,
            ignored: records_read.saturating_sub(accepted),
            rejected: 0,
        },
        redaction: RedactionProof {
            connector_type: source.connector_type().into(),
            pseudonymization:
                "installation-local HMAC-SHA256 for private server and event identifiers".into(),
            discarded_fields: vec![
                "arguments, results, payloads, headers, schemas, credentials and source bytes"
                    .into(),
            ],
            source_bytes_retained: false,
        },
    })
}

type Event<'a> = (Option<&'a str>, Option<&'a str>, McpEvidence);
type Projection<'a> = (
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
    Vec<Event<'a>>,
);

#[allow(clippy::too_many_lines)] // Source metadata projection stays together for privacy review.
fn project_row(
    row: &Value,
    source: McpSource,
    config: &VendorImportConfig,
    index: usize,
    output: &mut Vec<Observation>,
) -> Result<(), VendorImportError> {
    let text = |key: &str| row[key].as_str();
    let invalid = || VendorImportError::InvalidField {
        row: index,
        field: "mcp_metadata",
    };
    let (timestamp, server, endpoint, events): Projection<'_> = match source {
        McpSource::Cloudflare => {
            let method = text("Method");
            let denied =
                row["Success"] == false && matches!(text("Action"), Some("block" | "deny"));
            (
                text("Datetime"),
                text("ServerID"),
                text("ServerURL"),
                vec![(
                    method,
                    text("ToolCallName"),
                    if denied {
                        McpEvidence::ToolDenied
                    } else if method == Some("tools/call") {
                        McpEvidence::ToolCall
                    } else {
                        McpEvidence::Protocol
                    },
                )],
            )
        }
        McpSource::Kong => {
            let mcp = &row["ai"]["mcp"];
            if !mcp.is_object() {
                return Ok(());
            }
            let mut events = Vec::new();
            if let Some(rpc) = mcp["rpc"].as_array() {
                for entry in rpc {
                    events.push((
                        entry["method"].as_str(),
                        entry["tool_name"].as_str(),
                        if entry["method"] == "tools/call" {
                            McpEvidence::ToolCall
                        } else {
                            McpEvidence::Protocol
                        },
                    ));
                }
            }
            if let Some(audit) = mcp["audit"].as_array() {
                for entry in audit {
                    if entry["action"] == "deny"
                        && entry["primitive"] == "tool"
                        && entry["primitive_name"].is_string()
                    {
                        events.push((
                            Some("tools/call"),
                            entry["primitive_name"].as_str(),
                            McpEvidence::ToolDenied,
                        ));
                    }
                }
            }
            let timestamp = text("timestamp").or_else(|| text("started_at"));
            let server = mcp["mcp_server_id"]
                .as_str()
                .or_else(|| row["service"]["id"].as_str());
            (timestamp, server, row["request"]["url"].as_str(), events)
        }
        McpSource::Mcpx => {
            let payload = &row["payload"];
            match text("eventType") {
                Some("tool_used") => (
                    text("timestamp"),
                    payload["targetServerName"].as_str(),
                    None,
                    vec![(
                        Some("tools/call"),
                        payload["toolName"].as_str(),
                        McpEvidence::ToolCall,
                    )],
                ),
                Some("target_server_added") => (
                    text("timestamp"),
                    payload["name"].as_str(),
                    None,
                    vec![(None, None, McpEvidence::Configuration)],
                ),
                _ => return Ok(()),
            }
        }
        McpSource::Docker => {
            if text("schema_version") != Some("docker_mcp_inventory_v1") {
                return Err(invalid());
            }
            let mut events = vec![(None, None, McpEvidence::Configuration)];
            if let Some(tools) = row["tools"].as_array() {
                for tool in tools {
                    events.push((
                        None,
                        Some(tool.as_str().ok_or_else(invalid)?),
                        McpEvidence::Configuration,
                    ));
                }
            }
            (text("observed_at"), text("server"), text("url"), events)
        }
    };
    let observed_at = timestamp
        .and_then(|value| value.parse::<DateTime<Utc>>().ok())
        .or_else(|| {
            let value = if matches!(source, McpSource::Cloudflare) {
                &row["Datetime"]
            } else {
                &row["started_at"]
            };
            value.as_i64().and_then(|value| {
                if value > 100_000_000_000_000_000 {
                    Some(DateTime::from_timestamp_nanos(value))
                } else if value > 100_000_000_000_000 {
                    DateTime::from_timestamp_micros(value)
                } else if value > 100_000_000_000 {
                    DateTime::from_timestamp_millis(value)
                } else {
                    DateTime::from_timestamp(value, 0)
                }
            })
        })
        .ok_or_else(invalid)?;
    if observed_at.timestamp_millis() < 0
        || observed_at > config.received_at + chrono::Duration::minutes(5)
    {
        return Err(invalid());
    }
    let endpoint = endpoint
        .map(Url::parse)
        .transpose()
        .map_err(|_| invalid())?;
    if endpoint
        .as_ref()
        .is_some_and(|url| !matches!(url.scheme(), "https" | "http") || url.host_str().is_none())
    {
        return Err(invalid());
    }
    let entry = endpoint.as_ref().and_then(match_endpoint).or_else(|| {
        if matches!(source, McpSource::Docker) {
            text("image").and_then(match_image)
        } else {
            None
        }
    });
    let scoped = server
        .filter(|s| valid_mcp_identifier(s))
        .map(str::to_owned)
        .or_else(|| {
            endpoint.as_ref().map(|url| {
                format!(
                    "{}:{}{}",
                    url.host_str().unwrap_or_default(),
                    url.port_or_known_default().unwrap_or(443),
                    url.path()
                )
            })
        })
        .ok_or_else(invalid)?;
    let server_key = entry.map_or_else(
        || {
            config.pseudonymization_key.pseudonym_exact(
                "mcp_server",
                &format!(
                    "{}:{scoped}",
                    config
                        .source_lineage_id
                        .as_deref()
                        .unwrap_or(&config.connector_instance_id.to_string())
                ),
            )
        },
        |entry| entry.id.clone(),
    );
    let server_name = entry.map_or_else(
        || {
            server
                .filter(|s| valid_mcp_identifier(s))
                .unwrap_or("Uncatalogued MCP server")
                .to_owned()
        },
        |entry| entry.name.clone(),
    );
    // Kong names an uncatalogued server only by its ai.mcp.mcp_server_id UUID; the same line
    // carries the Kong service name (for example "mcp-github"), which people recognise. It is the
    // shown name only: the server ID stays the key, and event IDs are computed with the identity
    // name, so logs imported before this change still deduplicate (F-011).
    let shown_name = match (source, entry) {
        (McpSource::Kong, None) => row["service"]["name"]
            .as_str()
            .filter(|name| valid_mcp_identifier(name))
            .map_or_else(|| server_name.clone(), str::to_owned),
        _ => server_name.clone(),
    };
    for (event_index, (method, tool, evidence)) in events.into_iter().enumerate() {
        // Unknown protocol methods can be added by newer MCP revisions. Preserve server
        // protocol evidence while discarding unrecognized method text and any payload.
        let method = method.and_then(|method| {
            serde_json::from_value::<McpMethod>(Value::String(method.into())).ok()
        });
        if tool.is_some_and(|name| !valid_mcp_identifier(name))
            || (matches!(evidence, McpEvidence::ToolCall | McpEvidence::ToolDenied)
                && tool.is_none())
        {
            return Err(invalid());
        }
        let mut observation = Observation::new(
            config.installation_id,
            observed_at,
            ConnectorRef {
                instance_id: config.connector_instance_id,
                connector_type: source.connector_type().into(),
                implementation_version: config.implementation_version.clone(),
                source_lineage_id: config.source_lineage_id.clone(),
            },
            ObservationKind::AgentActivity,
            EvidenceReceipt::RecordDigest {
                algorithm: DigestAlgorithm::Sha256,
                digest: String::new(),
            },
        );
        observation.received_at = config.received_at;
        observation.mcp = Some(McpObservation {
            server_key: server_key.clone(),
            server_name: server_name.clone(),
            catalog_id: entry.map(|e| e.id.clone()),
            evidence,
            method,
            tool_name: tool.map(str::to_owned),
        });
        if let Some(url) = &endpoint {
            match url.host().ok_or_else(invalid)? {
                url::Host::Domain(host) => {
                    observation.destination.host =
                        Some(Hostname::parse(host).map_err(|_| invalid())?);
                }
                url::Host::Ipv4(address) => {
                    observation.destination.ip =
                        Some(IpAddress::parse(&address.to_string()).map_err(|_| invalid())?);
                }
                url::Host::Ipv6(address) => {
                    observation.destination.ip =
                        Some(IpAddress::parse(&address.to_string()).map_err(|_| invalid())?);
                }
            }
            observation.destination.port = url.port_or_known_default();
        }
        observation.outcome.action = Some(
            if evidence == McpEvidence::ToolDenied {
                "denied"
            } else {
                "observed"
            }
            .into(),
        );
        if matches!(source, McpSource::Cloudflare) {
            observation.outcome.result = row["Success"]
                .as_bool()
                .map(|success| if success { "completed" } else { "failed" }.into());
        }
        if matches!(evidence, McpEvidence::ToolCall | McpEvidence::ToolDenied) {
            observation.network.request_count = Some(1);
        }
        let email = text("UserEmail").and_then(crate::vendor::recognized_email);
        if let Some(email) = email {
            observation.actor.identity = Some(tally_core::IdentityObservation {
                subject_key: config
                    .pseudonymization_key
                    .pseudonym_exact("identity", &email),
                email: Some(email),
                source_subject: None,
                source_subject_kind: None,
                authority: Some(tally_core::IdentityAuthority::SourceNative),
                directory_key: None,
                application_key: None,
                display_label: None,
            });
        }
        // A consumer tag/group is not a person. Preserve recognized client products only.
        let client = row["payload"]["consumerTag"]
            .as_str()
            .and_then(tally_core::RequestClientKind::from_user_agent);
        observation.actor.request_client =
            client.map(|name| tally_core::RequestClientObservation {
                name: Some(name),
                agent_id: None,
            });
        let source_id = text("RayID")
            .or_else(|| text("id"))
            .or_else(|| row["request"]["id"].as_str());
        // RPC IDs distinguish repeated calls in one native Kong log envelope. Session/request
        // IDs enter a digest only and cannot disclose tokens or arbitrary source content.
        let rpc_id = if matches!(source, McpSource::Kong) {
            row["ai"]["mcp"]["rpc"]
                .get(event_index)
                .and_then(|rpc| rpc.get("id"))
        } else {
            None
        };
        let canonical = serde_json::to_vec(&(
            &observation.observed_at,
            &observation.mcp,
            &observation.actor,
            &observation.destination,
            source_id.map(|id| config.pseudonymization_key.pseudonym_exact("mcp_event", id)),
            rpc_id,
            row["ai"]["mcp"]["mcp_session_id"].as_str(),
        ))
        .map_err(|_| VendorImportError::Serialization)?;
        let digest = hex::encode(Sha256::digest(canonical));
        observation.observation_id = Uuid::new_v5(&config.connector_instance_id, digest.as_bytes());
        if let Some(mcp) = observation.mcp.as_mut() {
            mcp.server_name.clone_from(&shown_name);
        }
        observation.source = EvidenceReceipt::RecordDigest {
            algorithm: DigestAlgorithm::Sha256,
            digest,
        };
        output.push(observation);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cursor, PseudonymizationKey};

    fn config() -> VendorImportConfig {
        VendorImportConfig {
            installation_id: Uuid::from_u128(1),
            connector_instance_id: Uuid::from_u128(2),
            implementation_version: "test".into(),
            source_lineage_id: Some("company-mcp-gateway".into()),
            received_at: "2026-10-27T12:00:00Z".parse().unwrap(),
            checkpoint: Cursor("window-1".into()),
            pseudonymization_key: PseudonymizationKey::new(&[7; 32]).unwrap(),
        }
    }

    #[test]
    fn catalog_is_sourced_ranked_and_uses_exact_server_endpoints() {
        let catalog = catalog();
        assert_eq!(catalog.entries.len(), 177);
        let ranks = catalog
            .entries
            .iter()
            .filter_map(|e| e.popularity_rank)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(ranks, (1..=100).collect());
        assert_eq!(
            catalog
                .entries
                .iter()
                .map(|e| &e.id)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            177
        );
        assert!(
            catalog
                .entries
                .iter()
                .all(|entry| entry.source_url.starts_with("https://"))
        );
        assert!(match_host("api.github.com").is_none());
        assert!(match_host("github.com").is_none());
        assert!(match_host("mcp.context7.com.attacker.test").is_none());
        assert_eq!(match_host("MCP.Context7.com.").unwrap().id, "mcp.context7");
        assert!(
            match_endpoint(&Url::parse("https://mcp.context7.com/mcp-malicious").unwrap())
                .is_none()
        );
        assert!(
            match_endpoint(&Url::parse("https://mcp.context7.com:8443/mcp").unwrap()).is_none()
        );
        assert!(match_image("evil.test/mcp/playwright").is_none());
        assert_eq!(
            match_image("mcp/playwright:latest").unwrap().id,
            "mcp.playwright"
        );
    }

    #[test]
    fn native_gateway_fixtures_drop_content_and_keep_evidence_distinct() {
        for (source, input, count) in [
            (
                McpSource::Cloudflare,
                include_bytes!("../../../testing/fixtures/mcp/cloudflare.ndjson").as_slice(),
                1,
            ),
            (
                McpSource::Kong,
                include_bytes!("../../../testing/fixtures/mcp/kong.ndjson").as_slice(),
                3,
            ),
            (
                McpSource::Mcpx,
                include_bytes!("../../../testing/fixtures/mcp/mcpx.ndjson").as_slice(),
                2,
            ),
            (
                McpSource::Docker,
                include_bytes!("../../../testing/fixtures/mcp/docker.ndjson").as_slice(),
                3,
            ),
        ] {
            let imported = import_mcp_json(input, source, &config()).unwrap();
            assert_eq!(imported.batch.observations.len(), count);
            let serialized = serde_json::to_string(&imported).unwrap();
            assert!(!serialized.contains("MCP_SECRET_CANARY"));
            assert!(!serialized.contains("Bearer"));
            assert!(!serialized.contains("\"arguments\""));
            assert!(!imported.redaction.source_bytes_retained);
            let mut later = config();
            later.received_at += chrono::Duration::hours(1);
            later.checkpoint = Cursor("replay".into());
            let replay = import_mcp_json(input, source, &later).unwrap();
            assert_eq!(
                imported.batch.receipt.canonical_digest,
                replay.batch.receipt.canonical_digest
            );
            assert_eq!(
                imported
                    .batch
                    .observations
                    .iter()
                    .map(|o| o.observation_id)
                    .collect::<Vec<_>>(),
                replay
                    .batch
                    .observations
                    .iter()
                    .map(|o| o.observation_id)
                    .collect::<Vec<_>>()
            );
            if matches!(source, McpSource::Kong) {
                assert_eq!(
                    imported
                        .batch
                        .observations
                        .iter()
                        .filter(|o| o.mcp.as_ref().unwrap().evidence == McpEvidence::ToolCall)
                        .count(),
                    2
                );
                assert_eq!(
                    imported
                        .batch
                        .observations
                        .iter()
                        .filter(|o| o.mcp.as_ref().unwrap().evidence == McpEvidence::ToolDenied)
                        .count(),
                    1
                );
                assert!(
                    imported
                        .batch
                        .observations
                        .iter()
                        .all(|o| o.actor.identity.is_none())
                );
            }
            if matches!(source, McpSource::Docker) {
                assert!(
                    imported
                        .batch
                        .observations
                        .iter()
                        .all(|o| o.mcp.as_ref().unwrap().evidence == McpEvidence::Configuration)
                );
            }
        }
    }

    #[test]
    fn content_changes_do_not_change_receipts_but_distinct_rpc_calls_survive() {
        let input = include_str!("../../../testing/fixtures/mcp/kong.ndjson");
        let first = import_mcp_json(input.as_bytes(), McpSource::Kong, &config()).unwrap();
        let second = import_mcp_json(
            input
                .replace("MCP_SECRET_CANARY", "DIFFERENT_SECRET")
                .as_bytes(),
            McpSource::Kong,
            &config(),
        )
        .unwrap();
        assert_eq!(first.batch, second.batch);
        let duplicated = format!("{input}{input}");
        assert_eq!(
            import_mcp_json(duplicated.as_bytes(), McpSource::Kong, &config())
                .unwrap()
                .batch
                .observations
                .len(),
            3
        );
    }

    #[test]
    fn unknown_servers_are_discovered_with_source_scoped_private_keys() {
        let input = br#"{"timestamp":"2026-10-26T10:00:00Z","eventType":"tool_used","payload":{"toolName":"search","targetServerName":"internal-docs"}}"#;
        let first = import_mcp_json(input, McpSource::Mcpx, &config()).unwrap();
        let mcp = first.batch.observations[0].mcp.as_ref().unwrap();
        assert!(mcp.server_key.starts_with("p1_"));
        assert!(mcp.catalog_id.is_none());
        let mut other = config();
        other.source_lineage_id = Some("other-source".into());
        assert_ne!(
            mcp.server_key,
            import_mcp_json(input, McpSource::Mcpx, &other)
                .unwrap()
                .batch
                .observations[0]
                .mcp
                .as_ref()
                .unwrap()
                .server_key
        );
    }

    #[test]
    fn malformed_tools_and_oversized_records_fail_without_echoing_content() {
        for tool in ["https://private.test?secret=CANARY", "", "tool\nCANARY"] {
            let input = serde_json::json!({"timestamp":"2026-10-26T10:00:00Z","eventType":"tool_used","payload":{"toolName":tool,"targetServerName":"internal-docs"}}).to_string();
            let error = import_mcp_json(input.as_bytes(), McpSource::Mcpx, &config()).unwrap_err();
            assert!(!error.to_string().contains("CANARY"));
        }
        let input = vec![b'x'; MAX_RECORD_BYTES + 1];
        assert!(matches!(
            import_mcp_json(&input, McpSource::Mcpx, &config()),
            Err(VendorImportError::RecordTooLarge { .. })
        ));
        let ordinary = br#"{"timestamp":"2026-10-26T10:00:00Z","eventType":"agent_permission_updated","payload":{"args":"CANARY"}}"#;
        assert!(matches!(
            import_mcp_json(ordinary, McpSource::Mcpx, &config()),
            Err(VendorImportError::NoAcceptedRecords)
        ));
    }

    #[test]
    fn endpoint_process_and_configuration_do_not_invent_tool_calls() {
        let mut observation = import_mcp_json(
            include_bytes!("../../../testing/fixtures/mcp/cloudflare.ndjson"),
            McpSource::Cloudflare,
            &config(),
        )
        .unwrap()
        .batch
        .observations
        .remove(0);
        observation.mcp = None;
        enrich(&mut observation);
        let mcp = observation.mcp.unwrap();
        assert_eq!(mcp.evidence, McpEvidence::CatalogContact);
        assert!(mcp.tool_name.is_none());
        assert!(crate::agent_signatures::identify("docker", "docker logs playwright").is_none());
        assert!(
            crate::agent_signatures::identify("docker", "docker run evil.test/mcp/playwright")
                .is_none()
        );
        assert_eq!(
            crate::agent_signatures::identify(
                "docker",
                "docker run mcp/playwright:latest --token CANARY"
            )
            .unwrap(),
            ("mcp_server", "mcp.playwright".into())
        );
    }

    #[test]
    fn alias_names_do_not_inherit_catalog_approval_and_nanosecond_calls_remain_distinct() {
        let mcpx = import_mcp_json(
            include_bytes!("../../../testing/fixtures/mcp/mcpx.ndjson"),
            McpSource::Mcpx,
            &config(),
        )
        .unwrap();
        assert!(
            mcpx.batch
                .observations
                .iter()
                .all(|o| o.mcp.as_ref().unwrap().catalog_id.is_none())
        );
        let first = serde_json::json!({"Datetime":1_793_008_800_000_000_001_i64,"ServerID":"test","ServerURL":"https://mcp.context7.com/mcp","Method":"tools/call","ToolCallName":"query-docs","Success":false});
        let mut second = first.clone();
        second["Datetime"] = serde_json::json!(1_793_008_800_000_000_002_i64);
        let input = serde_json::to_vec(&vec![first, second]).unwrap();
        let imported = import_mcp_json(&input, McpSource::Cloudflare, &config()).unwrap();
        assert_eq!(imported.batch.observations.len(), 2);
        assert!(
            imported
                .batch
                .observations
                .iter()
                .all(|o| o.outcome.result.as_deref() == Some("failed"))
        );
        let mut invalid = imported.batch.observations[0].clone();
        invalid.mcp.as_mut().unwrap().method = None;
        assert!(matches!(
            ObservationBatch::build(vec![invalid], Cursor("invalid".into())),
            Err(crate::AdmissionError::InvalidMcpMetadata)
        ));
    }

    #[test]
    fn internal_ipv4_and_ipv6_gateway_destinations_are_metadata_not_dns_names() {
        for endpoint in ["http://127.0.0.1:8080/mcp", "http://[::1]:8080/mcp"] {
            let input = serde_json::json!({"started_at":1_793_008_800_000_i64,"request":{"url":endpoint},"ai":{"mcp":{"mcp_server_id":"internal-server","rpc":[{"id":1,"method":"tools/call","tool_name":"search"}]}}}).to_string();
            let imported = import_mcp_json(input.as_bytes(), McpSource::Kong, &config()).unwrap();
            let observation = &imported.batch.observations[0];
            assert!(observation.destination.host.is_none());
            assert!(observation.destination.ip.is_some());
            assert_eq!(observation.destination.port, Some(8080));
            assert!(observation.mcp.as_ref().unwrap().catalog_id.is_none());
        }
    }

    #[test]
    fn kong_servers_are_named_by_their_service_and_keep_their_identity() {
        // F-011: rows were named by the raw ai.mcp.mcp_server_id UUID although the same log line
        // carries service.name.
        let line = |service: serde_json::Value| {
            serde_json::json!({"started_at":1_793_008_800_000_i64,"request":{"id":"r-1","url":"https://mcp-gw.northwind.example/github/mcp"},"service":service,"ai":{"mcp":{"mcp_server_id":"b5230ee8-902a-9db3-fdff-03ae5df5ee3b","rpc":[{"id":"7","method":"tools/call","tool_name":"search_issues"}]}}}).to_string()
        };
        let named = import_mcp_json(
            line(serde_json::json!({"id":"b5230ee8-902a-9db3-fdff-03ae5df5ee3b","name":"mcp-github"})).as_bytes(),
            McpSource::Kong,
            &config(),
        )
        .unwrap();
        let unnamed = import_mcp_json(
            line(serde_json::json!({"id":"b5230ee8-902a-9db3-fdff-03ae5df5ee3b"})).as_bytes(),
            McpSource::Kong,
            &config(),
        )
        .unwrap();
        let (a, b) = (&named.batch.observations[0], &unnamed.batch.observations[0]);
        assert_eq!(a.mcp.as_ref().unwrap().server_name, "mcp-github");
        assert_eq!(
            b.mcp.as_ref().unwrap().server_name,
            "b5230ee8-902a-9db3-fdff-03ae5df5ee3b"
        );
        // The server ID stays the identity: same key, and the same event keeps its ID, so a log
        // imported before this change is still recognised as a duplicate.
        assert_eq!(
            a.mcp.as_ref().unwrap().server_key,
            b.mcp.as_ref().unwrap().server_key
        );
        assert_eq!(a.observation_id, b.observation_id);
        // An unsafe service name is not used.
        let unsafe_name = import_mcp_json(
            line(serde_json::json!({"name":"mcp github; drop"})).as_bytes(),
            McpSource::Kong,
            &config(),
        )
        .unwrap();
        assert_eq!(
            unsafe_name.batch.observations[0]
                .mcp
                .as_ref()
                .unwrap()
                .server_name,
            "b5230ee8-902a-9db3-fdff-03ae5df5ee3b"
        );
    }
}
