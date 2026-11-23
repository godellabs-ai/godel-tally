//! Durable inventory projection shared by standalone Tally and embedding hosts.
use serde::{Deserialize, Serialize};
use tally_core::{CloudResourceKind, Observation};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EstateRecord {
    pub id: Uuid,
    pub record_type: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub detail: EstateDetail,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EstateDetail {
    #[serde(default)]
    pub oauth: Option<tally_core::OAuthObservation>,
    #[serde(default)]
    pub saas_inventory: Option<tally_core::SaasInventoryObservation>,
    pub kind: String,
    pub name: String,
    pub source: Option<Uuid>,
    pub target: Option<Uuid>,
    pub platform: Option<String>,
    pub state: Option<String>,
    pub confidence: String,
    pub basis: String,
    pub connector_id: Uuid,
    pub connector_type: String,
    pub observation_id: Uuid,
    pub registry_entry_id: Option<String>,
    pub hostname: Option<String>,
    pub source_ip: Option<String>,
    pub model: Option<String>,
    pub process_id: Option<String>,
    pub parent_process_id: Option<String>,
    pub region: Option<String>,
    pub identity_kind: Option<String>,
    pub config_file: Option<String>,
    pub port: Option<u16>,
    pub namespace: Option<String>,
    pub workload_kind: Option<String>,
    pub runtime_image: Option<String>,
    pub model_family: Option<String>,
    pub model_catalog_key: Option<String>,
    pub model_owner: Option<String>,
    pub country_code: Option<String>,
    pub modalities: Option<Vec<String>>,
    pub capabilities: Option<Vec<String>>,
    pub model_providers: Option<Vec<String>>,
    pub evidence_sources: Option<Vec<String>>,
    pub additional_source_ips: Option<Vec<String>>,
    #[serde(default)]
    pub mcp_server_key: Option<String>,
    #[serde(default)]
    pub mcp_tool_name: Option<String>,
    #[serde(default)]
    pub mcp_evidence: Option<tally_core::McpEvidence>,
    #[serde(default)]
    pub software: Option<tally_core::SoftwareObservation>,
    #[serde(default)]
    pub software_device_key: Option<String>,
    #[serde(default)]
    pub software_source_scope: Option<String>,
    /// Latest source-reported action/result, bounded. Absent for records projected before it existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// Source observation kind, so evidence without a reported origin keeps its meaning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_kind: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ai_request: bool,
}

/// Deterministic identities never join people using an IP address. An Entra object ID is used
/// only when supplied by the source; otherwise the source-scoped identity is preserved.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn project(observation: &Observation) -> Vec<EstateRecord> {
    let mut graph = Projection {
        observation,
        records: Vec::new(),
    };
    if let Some(payload) = &observation.saas_inventory {
        if let tally_core::SaasInventoryEvidence::Record(record) = &payload.evidence {
            let (kind, name) = match record {
                tally_core::SaasInventoryRecord::ApplicationInstallation {
                    application, ..
                } => ("saas_application", application.name.clone()),
                tally_core::SaasInventoryRecord::SeatAssignment {
                    application,
                    subject,
                    ..
                } => (
                    "saas_seat",
                    format!(
                        "{} · assigned to {}",
                        application.name,
                        subject
                            .identity
                            .as_ref()
                            .and_then(|i| i.email.as_deref().or(i.display_label.as_deref()))
                            .unwrap_or(&subject.source_id)
                    ),
                ),
                tally_core::SaasInventoryRecord::ManagedAgent { name, .. } => {
                    ("managed_agent_inventory", name.clone())
                }
            };
            if let Some(key) = &payload.entity_key {
                graph.node(
                    kind,
                    &format!("{}:{key}", observation.connector.instance_id),
                    &name,
                    None,
                );
            }
        }
        return graph.records;
    }
    // Snapshot health stays in coverage/events; authentication stays in events. Neither is a runtime.
    if let Some(oauth) = &observation.oauth {
        if let (Some(app), Some(key)) = (&oauth.application, &oauth.application_key) {
            match &oauth.evidence {
                tally_core::OAuthEvidence::Application => {
                    graph.node(
                        if app.client_id.is_some() {
                            "oauth_application"
                        } else {
                            "identity_application"
                        },
                        &format!(
                            "{}:{}",
                            observation.connector.instance_id,
                            oauth.entity_key.as_deref().unwrap_or(key)
                        ),
                        &app.name,
                        None,
                    );
                }
                tally_core::OAuthEvidence::Grant(grant) => {
                    // Separate source entities prevent grant snapshots overwriting app lifecycle.
                    graph.node(
                        "oauth_grant",
                        &format!(
                            "{}:{}",
                            observation.connector.instance_id,
                            oauth.entity_key.as_deref().unwrap_or(key)
                        ),
                        &format!(
                            "{} · {} consent",
                            app.name,
                            if grant.principal.kind == tally_core::OAuthPrincipalKind::Tenant {
                                "tenant"
                            } else {
                                "principal"
                            }
                        ),
                        None,
                    );
                }
                tally_core::OAuthEvidence::TokenMetadata(_) => {
                    graph.node(
                        "oauth_token",
                        &format!(
                            "{}:{}",
                            observation.connector.instance_id,
                            oauth.entity_key.as_deref().unwrap_or(key)
                        ),
                        &format!("{} · refresh-token metadata", app.name),
                        None,
                    );
                }
                tally_core::OAuthEvidence::SignIn(_)
                | tally_core::OAuthEvidence::Snapshot(_)
                | tally_core::OAuthEvidence::SnapshotPage(_)
                | tally_core::OAuthEvidence::CollectionProgress(_) => (),
            }
        }
        return graph.records;
    }
    let agent = &observation.agent;
    let actor = &observation.actor;
    let person = actor.identity.as_ref().map(|identity| {
        let key = agent
            .directory_object_id
            .as_deref()
            .unwrap_or(&identity.subject_key);
        let label = identity
            .email
            .as_deref()
            .or(identity.source_subject.as_deref())
            .unwrap_or("Unresolved identity");
        graph.node("identity", key, label, None)
    });
    let local_hostname = if is_ingress_flow(observation) {
        observation
            .destination
            .host
            .as_ref()
            .map(tally_core::Hostname::as_str)
    } else {
        actor.hostname.as_deref()
    };
    let local_ip = if is_ingress_flow(observation) {
        observation.destination.ip.as_ref()
    } else {
        actor.source_ip.as_ref()
    };
    // These feeds can aggregate multiple producers/VPCs. Their source-reported identifiers
    // and address-only candidates must retain that scope in the durable map projection.
    let passive_network = matches!(
        observation.connector.connector_type.as_str(),
        "aws_route53_resolver_v1" | "generic_dns_logs_v1" | "generic_proxy_logs_v1"
    );
    let device_key = if passive_network {
        let scope = observation
            .network
            .network_key
            .as_deref()
            .or(observation.cloud.scope_key.as_deref())
            .or(observation.connector.source_lineage_id.as_deref())
            .unwrap_or("unscoped");
        actor
            .device_key
            .as_deref()
            .map(|key| format!("{}:device:{key}", observation.connector.instance_id))
            .or_else(|| {
                local_hostname.map(|host| {
                    format!(
                        "{}:{scope}:hostname:{host}",
                        observation.connector.instance_id
                    )
                })
            })
            .or_else(|| {
                local_ip
                    .filter(|_| observation.network.network_key.is_some())
                    .map(|ip| {
                        format!(
                            "{}:{scope}:address:{}",
                            observation.connector.instance_id,
                            ip.as_str()
                        )
                    })
            })
    } else if observation.software.is_some() || local_host(observation) {
        // One computer per local-host source, whatever the evidence kind.
        actor
            .device_key
            .as_ref()
            .map(|key| format!("{}:{key}", observation.connector.instance_id))
    } else {
        local_hostname
            .map(str::to_lowercase)
            .or_else(|| actor.device_key.as_deref().map(str::to_lowercase))
            .or_else(|| local_ip.map(|ip| format!("source-ip:{}", ip.as_str())))
    };
    // An inventory source's own device name (for example Intune's "Alice’s MacBook Pro", which
    // is not a valid hostname) labels the device when there is no hostname. It is a label only:
    // the device key above never uses it, so it cannot merge two devices.
    let inventory_name = observation
        .inventory
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty());
    // A Route 53 query log names the EC2 instance that asked (srcids.instance); the device is keyed
    // by that instance's pseudonym, so it is one machine, not a shared source address. The raw
    // instance ID is never shown.
    let instance_label = (observation.connector.connector_type == "aws_route53_resolver_v1"
        && local_hostname.is_none()
        && actor.device_key.is_some())
    .then(|| local_ip.map(|ip| format!("AWS instance at {}", ip.as_str())))
    .flatten();
    let device = device_key.as_deref().map(|key| {
        graph.node(
            "device",
            key,
            local_hostname
                .or(inventory_name)
                .or(instance_label.as_deref())
                .unwrap_or_else(|| {
                    local_ip.map_or("Unresolved endpoint", tally_core::IpAddress::as_str)
                }),
            None,
        )
    });
    let workload = observation.workload.workload_key.as_deref().map(|key| {
        graph.node(
            "workload",
            key,
            observation
                .workload
                .workload_name
                .as_deref()
                .unwrap_or("AI workload"),
            None,
        )
    });
    if let Some(software) = &observation.software {
        // Model folders found by the local-host scanner are files, not an installed application.
        let (kind, relationship) =
            if local_host(observation) && software.match_basis == "model_artifact" {
                ("model_files", "stores")
            } else {
                ("software", "has installed")
            };
        let app = graph.node(
            kind,
            &format!("{}:{}", observation.connector.instance_id, software.key),
            &software.name,
            None,
        );
        if let Some(device) = device {
            graph.edge(device, app, relationship);
        }
    }
    let runtime = observation
        .mcp
        .as_ref()
        .map(|mcp| {
            graph.node(
                "mcp_server",
                &mcp.server_key,
                &mcp.server_name,
                mcp.catalog_id.as_deref(),
            )
        })
        .or_else(|| {
            agent.key.as_deref().map(|key| {
                graph.node(
                    agent.kind.as_deref().unwrap_or("agent"),
                    key,
                    agent.name.as_deref().unwrap_or("AI agent"),
                    None,
                )
            })
        });
    if let (Some(server), Some(mcp)) = (runtime, observation.mcp.as_ref())
        && let Some(tool) = &mcp.tool_name
    {
        let tool_id = graph.node(
            "mcp_tool",
            &format!("{}:{tool}", mcp.server_key),
            tool,
            mcp.catalog_id.as_deref(),
        );
        graph.edge(server, tool_id, "exposes");
    }
    let cloud_runtime =
        if runtime.is_none() && observation.cloud.resource_kind == Some(CloudResourceKind::Agent) {
            observation
                .cloud
                .resource_key
                .as_deref()
                .map(|key| graph.node("agent", key, "Managed cloud agent", None))
        } else {
            None
        };
    let runtime = runtime.or(cloud_runtime);
    let parent = agent.parent_key.as_deref().map(|key| {
        graph.node(
            "agent",
            key,
            agent.parent_name.as_deref().unwrap_or("Parent agent"),
            None,
        )
    });
    if let (Some(parent), Some(child)) = (parent, runtime) {
        graph.edge(
            parent,
            child,
            if observation.kind == tally_core::ObservationKind::ProcessStart {
                "parent of"
            } else if observation.mcp.is_some() || agent.kind.as_deref() == Some("mcp_server") {
                "calls"
            } else {
                "spawns"
            },
        );
    }
    if let Some(device) = device {
        if let Some(person) = person {
            graph.edge(
                person,
                device,
                if local_hostname.is_some() {
                    "observed on"
                } else {
                    "observed from"
                },
            );
        }
        if let Some(runtime) = parent.or(runtime) {
            graph.edge(
                device,
                runtime,
                if let Some(relationship) = local_host_runtime(observation) {
                    relationship
                } else if observation.kind == tally_core::ObservationKind::ProcessStart {
                    "reported start"
                } else if agent.platform.as_deref() == Some("remote") {
                    "connects to"
                } else if agent.kind.as_deref() == Some("mcp_config") {
                    "declares"
                } else {
                    "runs"
                },
            );
        }
    } else if let (Some(person), Some(runtime)) = (person, runtime) {
        graph.edge(person, runtime, "associated with");
    }
    if let (Some(workload), Some(runtime)) = (workload, runtime) {
        graph.edge(
            workload,
            runtime,
            if agent.platform.as_deref() == Some("n8n") {
                "contains"
            } else {
                "hosts"
            },
        );
    }
    let provider = observation
        .service
        .vendor_application_id
        .as_deref()
        .map(|entry| graph.node("provider", entry, entry, Some(entry)));
    let remote_hostname = if is_ingress_flow(observation) {
        actor.hostname.as_deref()
    } else {
        observation
            .destination
            .host
            .as_ref()
            .map(tally_core::Hostname::as_str)
    };
    let destination = remote_hostname.map(|host| {
        graph.node(
            "endpoint",
            host,
            host,
            observation.service.vendor_application_id.as_deref(),
        )
    });
    let model = observation
        .service
        .declared_model_id
        .as_deref()
        .map(|name| {
            let key = format!(
                "{}:{name}",
                observation
                    .service
                    .vendor_application_id
                    .as_deref()
                    .unwrap_or("unknown")
            );
            graph.node(
                "model",
                &key,
                name,
                observation.service.vendor_application_id.as_deref(),
            )
        });
    let origin = runtime.or(workload).or(device).or(person);
    if let (Some(source), Some(target)) = (origin, destination.or(model).or(provider)) {
        graph.edge(
            source,
            target,
            if observation.agent.platform.as_deref() == Some("n8n") {
                "configured to use"
            } else if passive_network && observation.kind == tally_core::ObservationKind::DnsQuery {
                "queried"
            } else if observation.outcome.action.as_deref() == Some("model_invocation_attempted") {
                // The provider rejected the invocation: contact with the service, not a call.
                "observed connection"
            } else if observation.service.ai_request {
                "calls"
            } else {
                "observed connection"
            },
        );
    }
    if let (Some(endpoint), Some(provider)) = (destination, provider) {
        graph.edge(endpoint, provider, "provided by");
    }
    if let (Some(model), Some(provider)) = (model, provider) {
        graph.edge(model, provider, "provided by");
    }
    if let (Some(endpoint), Some(model)) = (destination, model) {
        graph.edge(endpoint, model, "serves");
    }
    // Cloud model/deployment inventory can lack a DNS endpoint and a declared model name.
    if runtime.is_none()
        && let Some(key) = observation.cloud.resource_key.as_deref()
    {
        let label = managed_resource_label(observation);
        let resource = graph.node_with("workload", key, &label, None, |detail| {
            detail.workload_kind = Some(MANAGED_AI_RESOURCE.to_owned());
        });
        if let Some(provider) = provider {
            graph.edge(resource, provider, "provided by");
        }
    }
    graph.records
}

/// `workload_kind` of a managed cloud AI resource node (model, deployment, endpoint, agent).
pub const MANAGED_AI_RESOURCE: &str = "managed_ai_resource";

/// "Vertex AI endpoint · us-central1": service, resource kind and region. Customer-chosen
/// display names are not used (the importers discard them), so equal labels can be distinct
/// resources (F-025).
fn managed_resource_label(o: &Observation) -> String {
    use tally_core::{CloudProviderService as Service, CloudResourceKind as Kind};
    let service = match o.cloud.provider_service {
        Some(Service::AwsBedrock) => "Amazon Bedrock",
        Some(Service::AwsSagemaker) => "Amazon SageMaker",
        Some(Service::AzureOpenai) => "Azure OpenAI",
        Some(Service::AzureAiFoundry) => "Azure AI Foundry",
        Some(Service::GcpVertexAi) => "Vertex AI",
        None => "Managed AI",
    };
    let kind = match o.cloud.resource_kind {
        Some(Kind::InferenceEndpoint) => "endpoint",
        Some(Kind::ModelDeployment) => "deployment",
        Some(Kind::FoundationModel | Kind::ModelArtifact) => "model",
        Some(Kind::Agent) => "agent",
        Some(Kind::KnowledgeBase) => "knowledge base",
        _ => "resource",
    };
    match o
        .cloud
        .region
        .as_deref()
        .filter(|region| !region.is_empty())
    {
        Some(region) => format!("{service} {kind} · {region}"),
        None => format!("{service} {kind}"),
    }
}

fn local_host(o: &Observation) -> bool {
    o.connector.connector_type == LOCAL_HOST_CONNECTOR_TYPE
}

pub const LOCAL_HOST_CONNECTOR_TYPE: &str = "local_host_v1";

/// The local-host scanner saw a process or loaded model itself (`is running`), or a model a
/// local server only lists as available (`stores`). Other sources report starts and activity.
fn local_host_runtime(o: &Observation) -> Option<&'static str> {
    if !local_host(o) {
        return None;
    }
    match o.agent.state.as_deref() {
        Some("running") => Some("is running"),
        Some("available") => Some("stores"),
        _ => None,
    }
}

/// Browser AI use from the local-host scanner: the computer, its account and the registry
/// product, linked by `visited`. This is written to inventory only; the observation is never an
/// event, so no visit timeline exists.
#[must_use]
pub fn project_browser_use(observation: &Observation) -> Vec<EstateRecord> {
    let (Some(device_key), Some(product)) = (
        observation.actor.device_key.as_deref(),
        observation.service.vendor_application_id.as_deref(),
    ) else {
        return Vec::new();
    };
    let mut graph = Projection {
        observation,
        records: Vec::new(),
    };
    let device = graph.node(
        "device",
        &format!("{}:{device_key}", observation.connector.instance_id),
        observation
            .actor
            .hostname
            .as_deref()
            .unwrap_or("This computer"),
        None,
    );
    if let Some(identity) = &observation.actor.identity {
        let label = identity
            .email
            .as_deref()
            .or(identity.source_subject.as_deref())
            .unwrap_or("Unresolved identity");
        let person = graph.node("identity", &identity.subject_key, label, None);
        graph.edge(person, device, "observed on");
    }
    let provider = graph.node("provider", product, product, Some(product));
    graph.edge(device, provider, "visited");
    for record in &mut graph.records {
        record.detail.observation_kind = Some("browser_activity".into());
    }
    graph.records
}

fn is_ingress_flow(o: &Observation) -> bool {
    o.cloud.usage_kind == Some(tally_core::CloudUsageKind::NetworkFlow)
        && o.network.direction == Some(tally_core::FlowDirection::Ingress)
}

struct Projection<'a> {
    observation: &'a Observation,
    records: Vec<EstateRecord>,
}
impl Projection<'_> {
    fn detail(&self) -> EstateDetail {
        let o = self.observation;
        EstateDetail {
            confidence: o.agent.attribution_confidence.clone().unwrap_or_else(|| {
                if o.actor.identity.is_some() {
                    "source_reported"
                } else {
                    "unattributed"
                }
                .to_owned()
            }),
            basis: o
                .agent
                .attribution_basis
                .clone()
                .unwrap_or_else(|| "Source metadata; no IP-based identity join".to_owned()),
            connector_id: o.connector.instance_id,
            connector_type: o.connector.connector_type.clone(),
            observation_id: o.observation_id,
            platform: o.agent.platform.clone(),
            state: o.agent.state.clone(),
            hostname: if is_ingress_flow(o) {
                o.destination
                    .host
                    .as_ref()
                    .map(|host| host.as_str().to_owned())
            } else {
                o.actor.hostname.clone()
            },
            source_ip: if is_ingress_flow(o) {
                o.destination.ip.as_ref()
            } else {
                o.actor.source_ip.as_ref()
            }
            .map(|ip| ip.as_str().to_owned()),
            model: o.service.declared_model_id.clone(),
            process_id: o.agent.process_id.clone(),
            parent_process_id: o.agent.parent_process_id.clone(),
            region: o.cloud.region.clone(),
            identity_kind: o.agent.identity_kind.clone(),
            config_file: o.agent.config_file.clone(),
            namespace: o.workload.namespace_name.clone(),
            workload_kind: o.workload.workload_kind.and_then(|kind| {
                serde_json::to_value(kind)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_owned))
            }),
            runtime_image: o.workload.runtime_image.clone(),
            additional_source_ips: Some(
                o.actor
                    .additional_source_ips
                    .iter()
                    .map(|ip| ip.as_str().to_owned())
                    .collect(),
            ),
            mcp_server_key: o.mcp.as_ref().map(|mcp| mcp.server_key.clone()),
            mcp_tool_name: o.mcp.as_ref().and_then(|mcp| mcp.tool_name.clone()),
            mcp_evidence: o.mcp.as_ref().map(|mcp| mcp.evidence),
            software: o.software.clone(),
            oauth: o.oauth.clone(),
            saas_inventory: o.saas_inventory.clone(),
            software_device_key: o.software.as_ref().and(o.actor.device_key.clone()),
            observation_kind: serde_json::to_value(o.kind)
                .ok()
                .and_then(|kind| kind.as_str().map(str::to_owned)),
            ai_request: o.service.ai_request,
            outcome: o
                .outcome
                .action
                .as_deref()
                .or(o.outcome.result.as_deref())
                .map(|value| value.chars().take(64).collect()),
            software_source_scope: o
                .software
                .as_ref()
                .map(|_| o.saas.tenant_key.clone().unwrap_or_else(|| "source".into())),
            ..EstateDetail::default()
        }
    }
    fn node(&mut self, kind: &str, key: &str, name: &str, registry: Option<&str>) -> Uuid {
        self.node_with(kind, key, name, registry, |_| {})
    }
    fn node_with(
        &mut self,
        kind: &str,
        key: &str,
        name: &str,
        registry: Option<&str>,
        adjust: impl FnOnce(&mut EstateDetail),
    ) -> Uuid {
        let id = Uuid::new_v5(
            &self.observation.installation_id,
            format!("estate:{kind}:{key}").as_bytes(),
        );
        let mut detail = self.detail();
        if kind == "endpoint" {
            detail.port = self.observation.destination.port;
        }
        if kind == "device" && key.starts_with("source-ip:") {
            detail.state = Some("source address".into());
            detail.basis.push_str(". A source IP can be a proxy or shared address; it does not prove a unique device.");
        }
        kind.clone_into(&mut detail.kind);
        detail.name = name.chars().take(256).collect();
        detail.registry_entry_id = registry.map(str::to_owned);
        if kind == "mcp_server" {
            detail.mcp_tool_name = None;
        }
        adjust(&mut detail);
        self.push(id, "node", detail);
        id
    }
    fn edge(&mut self, source: Uuid, target: Uuid, relationship: &str) {
        let id = Uuid::new_v5(
            &self.observation.installation_id,
            format!(
                "estate:{source}:{target}:{relationship}:{}",
                self.observation.connector.instance_id
            )
            .as_bytes(),
        );
        let mut detail = self.detail();
        relationship.clone_into(&mut detail.kind);
        relationship.clone_into(&mut detail.name);
        detail.source = Some(source);
        detail.target = Some(target);
        self.push(id, "edge", detail);
    }
    fn push(&mut self, id: Uuid, record_type: &str, detail: EstateDetail) {
        self.records.push(EstateRecord {
            id,
            record_type: record_type.to_owned(),
            first_seen: self.observation.observed_at.timestamp_millis(),
            last_seen: self.observation.observed_at.timestamp_millis(),
            detail,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_mcp_calls_keep_parent_relationships_distinct_from_subagents() {
        let mut observation = Observation::new(
            Uuid::from_u128(1),
            chrono::Utc::now(),
            tally_core::ConnectorRef {
                instance_id: Uuid::from_u128(2),
                connector_type: "runtime".into(),
                implementation_version: "test".into(),
                source_lineage_id: None,
            },
            tally_core::ObservationKind::AgentActivity,
            tally_core::EvidenceReceipt::ExternalPointer {
                source_record_id: "event-1".into(),
                location_hint: None,
            },
        );
        observation.agent.key = Some("child".into());
        observation.agent.name = Some("GitHub MCP".into());
        observation.agent.kind = Some("mcp_server".into());
        observation.agent.parent_key = Some("coding-install".into());
        observation.agent.parent_name = Some("Codex".into());
        let records = project(&observation);
        let parent = records.iter().find(|r| r.detail.name == "Codex").unwrap();
        let child = records
            .iter()
            .find(|r| r.detail.name == "GitHub MCP")
            .unwrap();
        assert!(records.iter().any(|r| r.detail.kind == "calls"
            && r.detail.source == Some(parent.id)
            && r.detail.target == Some(child.id)));
        observation.kind = tally_core::ObservationKind::ProcessStart;
        observation.actor.device_key = Some("device".into());
        let process_records = project(&observation);
        assert!(process_records.iter().any(|r| r.detail.kind == "parent of"));
        assert!(
            process_records
                .iter()
                .any(|r| r.detail.kind == "reported start")
        );
        assert!(
            !process_records
                .iter()
                .any(|r| ["calls", "runs", "spawns"].contains(&r.detail.kind.as_str()))
        );
        observation.kind = tally_core::ObservationKind::AgentActivity;
        observation.agent.kind = Some("agent".into());
        assert!(
            project(&observation)
                .iter()
                .any(|r| r.detail.kind == "spawns")
        );
    }
    #[test]
    fn a_rejected_cloud_invocation_is_not_drawn_as_a_call() {
        // F-018: a Bedrock call AWS rejected is an attempt: "observed connection", never "calls".
        let mut o = Observation::new(
            Uuid::from_u128(1),
            chrono::Utc::now(),
            tally_core::ConnectorRef {
                instance_id: Uuid::from_u128(2),
                connector_type: "aws_managed_ai_inventory_api_v1".into(),
                implementation_version: "test".into(),
                source_lineage_id: None,
            },
            tally_core::ObservationKind::CloudUsage,
            tally_core::EvidenceReceipt::ExternalPointer {
                source_record_id: "fixture".into(),
                location_hint: None,
            },
        );
        o.actor.source_ip = Some(tally_core::IpAddress::parse("198.51.100.7").unwrap());
        o.destination.host =
            Some(tally_core::Hostname::parse("bedrock-runtime.us-east-1.amazonaws.com").unwrap());
        o.service.ai_request = true;
        o.outcome.action = Some("model_invoked".into());
        let kinds = |o: &Observation| {
            project(o)
                .into_iter()
                .filter(|r| r.record_type == "edge")
                .map(|r| r.detail.kind)
                .collect::<Vec<_>>()
        };
        assert!(kinds(&o).contains(&"calls".to_owned()));
        o.outcome.action = Some("model_invocation_attempted".into());
        let attempted = kinds(&o);
        assert!(!attempted.contains(&"calls".to_owned()), "{attempted:?}");
        assert!(
            attempted.contains(&"observed connection".to_owned()),
            "{attempted:?}"
        );
    }

    #[test]
    fn mdm_device_without_a_dns_hostname_keeps_its_inventory_name() {
        // F-014: Intune reports "Ramanan’s MacBook Pro (2)", which is not a valid hostname, so
        // the device had no hostname and was drawn as "Unresolved endpoint".
        let mut o = Observation::new(
            Uuid::from_u128(1),
            chrono::Utc::now(),
            tally_core::ConnectorRef {
                instance_id: Uuid::from_u128(2),
                connector_type: "intune_inventory_v1".into(),
                implementation_version: "test".into(),
                source_lineage_id: None,
            },
            tally_core::ObservationKind::NetworkMapping,
            tally_core::EvidenceReceipt::ExternalPointer {
                source_record_id: "fixture".into(),
                location_hint: None,
            },
        );
        o.actor.device_key = Some("intune-device-1".into());
        o.inventory.display_name = Some("Ramanan’s MacBook Pro (2)".into());
        let records = project(&o);
        let device = records
            .iter()
            .find(|r| r.record_type == "node" && r.detail.kind == "device")
            .expect("device node");
        assert_eq!(device.detail.name, "Ramanan’s MacBook Pro (2)");
        // A hostname, when there is one, still names the device; the inventory name is a label
        // only and never part of the device key.
        let key = device.id;
        o.actor.hostname = Some("ramanans-mbp".into());
        let named = project(&o);
        let device = named
            .iter()
            .find(|r| r.record_type == "node" && r.detail.kind == "device")
            .unwrap();
        assert_eq!(device.detail.name, "ramanans-mbp");
        o.actor.hostname = None;
        o.inventory.display_name = Some("Someone else’s Mac".into());
        let renamed = project(&o);
        assert!(renamed.iter().any(|r| r.id == key), "same device key");
        // Without any name or address the placeholder stays.
        o.inventory.display_name = None;
        assert!(
            project(&o)
                .iter()
                .any(|r| r.detail.kind == "device" && r.detail.name == "Unresolved endpoint")
        );
    }
    #[test]
    fn passive_dns_map_preserves_scope_and_avoids_unscoped_address_devices() {
        let mut o = Observation::new(
            Uuid::from_u128(1),
            chrono::Utc::now(),
            tally_core::ConnectorRef {
                instance_id: Uuid::from_u128(2),
                connector_type: "aws_route53_resolver_v1".into(),
                implementation_version: "test".into(),
                source_lineage_id: None,
            },
            tally_core::ObservationKind::DnsQuery,
            tally_core::EvidenceReceipt::ExternalPointer {
                source_record_id: "fixture".into(),
                location_hint: None,
            },
        );
        o.actor.source_ip = Some(tally_core::IpAddress::parse("10.1.2.3").unwrap());
        o.destination.host = Some(tally_core::Hostname::parse("api.openai.com").unwrap());
        o.cloud.scope_key = Some("profile-a".into());
        assert!(!project(&o).iter().any(|r| r.detail.kind == "device"));
        o.network.network_key = Some("vpc-a".into());
        let records = project(&o);
        let device = records
            .iter()
            .find(|r| r.detail.kind == "device")
            .unwrap()
            .id;
        assert!(records.iter().any(|r| r.detail.kind == "queried"));
        assert!(!records.iter().any(|r| r.detail.kind == "calls"));
        o.network.network_key = Some("vpc-b".into());
        assert_ne!(
            project(&o)
                .iter()
                .find(|r| r.detail.kind == "device")
                .unwrap()
                .id,
            device
        );
        o.actor.device_key = Some("scoped-native-id-a".into());
        o.actor.hostname = Some("duplicate-hostname".into());
        let first = project(&o)
            .iter()
            .find(|r| r.detail.kind == "device")
            .unwrap()
            .id;
        o.actor.device_key = Some("scoped-native-id-b".into());
        assert_ne!(
            project(&o)
                .iter()
                .find(|r| r.detail.kind == "device")
                .unwrap()
                .id,
            first
        );
    }
}
