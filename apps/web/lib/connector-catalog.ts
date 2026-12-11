export type ConnectorCategoryId =
  | "ai-platforms"
  | "cloud-ai"
  | "ai-gateways"
  | "mcp"
  | "mdm"
  | "identity"
  | "saas"
  | "endpoint-security"
  | "internet-security"
  | "infrastructure";

export type ConnectorSchemaId =
  | "teams_inventory"
  | "github_inventory"
  | "aws_agentcore_inventory"
  | "vertex_agent_inventory"
  | "generic_saas_inventory"
  | "entra_oauth"
  | "google_workspace_oauth"
  | "okta_oauth"
  | "cloudflare_mcp" | "kong_mcp" | "mcpx" | "docker_mcp"
  | "iru_inventory" | "addigy_inventory" | "intune_inventory" | "jamf_inventory"
  | "servicenow_agents"
  | "n8n_agents"
  | "copilot_studio_agents"
  | "langgraph_agents"
  | "dify_agents"
  | "openai_agents"
  | "claude_agents"
  | "gemini_agents"
  | "defender_stream"
  | "zscaler"
  | "palo_alto"
  | "route53_resolver" | "generic_dns" | "generic_proxy"
  | "nextdns"
  | "ai_gateway"
  | "rapid7_edr"
  | "rapid7_processes"
  | "netskope"
  | "crowdstrike_edr"
  | "casb_api"
  | "zt_gateway"
  | "aws_bedrock"
  | "aws_vpc_flow_logs"
  | "azure_vnet_flow_logs"
  | "gcp_vpc_flow_logs"
  | "gcp_vertex"
  | "azure_openai"
  | "litellm"
  | "kubernetes"
  | "microsoft_defender"
  | "cato_networks";

export interface ConnectorDefinition {
  schemaId: ConnectorSchemaId;
  title: string;
  vendorIdentifier: string;
  description: string;
  category: ConnectorCategoryId;
  connectorTypes: readonly string[];
}

export const CONNECTOR_CATEGORIES: ReadonlyArray<{
  id: ConnectorCategoryId;
  label: string;
  description: string;
}> = [
  {
    id: "ai-platforms",
    label: "AI agents & workflows",
    description: "Discover agents and AI workflows configured in application workspaces.",
  },
  {
    id: "cloud-ai",
    label: "Cloud AI platforms",
    description: "Discover model deployments and agent runtimes in AWS, Azure and Google Cloud.",
  },
  {
    id: "ai-gateways",
    label: "AI gateways & proxies",
    description: "Inspect model routing, providers and request activity at AI gateways.",
  },
  {
    id: "mcp",
    label: "MCP servers & gateways",
    description: "Discover configured MCP servers and tool activity reported by MCP gateways.",
  },
  {
    id: "mdm",
    label: "Device management (MDM)",
    description: "Inventory managed devices, their assigned users and installed AI applications.",
  },
  {
    id: "identity",
    label: "Identity & OAuth",
    description: "Discover AI applications, grants and sign-ins reported by identity providers.",
  },
  {
    id: "saas",
    label: "SaaS apps & licenses",
    description: "Inventory installed SaaS applications, integrations and license assignments.",
  },
  {
    id: "endpoint-security",
    label: "Endpoint security",
    description: "Collect device, process and network activity from endpoint security tools.",
  },
  {
    id: "internet-security",
    label: "DNS & network security",
    description: "Observe network destinations in DNS, proxy, firewall and secure web gateway logs.",
  },
  {
    id: "infrastructure",
    label: "Infrastructure discovery",
    description: "Discover Kubernetes workloads and observe network flows in AWS, Azure and Google Cloud.",
  },
];

export const CONNECTOR_CATALOG: readonly ConnectorDefinition[] = [
  { schemaId: "vertex_agent_inventory", title: "Google Vertex Agent Engine runtimes", vendorIdentifier: "gcp", description: "Configured reasoning engines in one Google Cloud project and region, with paged inventory and freshness. Configuration does not establish execution or MCP invocation.", category: "cloud-ai", connectorTypes: ["vertex_agent_inventory_v1"] },
  { schemaId: "aws_agentcore_inventory", title: "AWS AgentCore runtimes", vendorIdentifier: "aws", description: "Configured runtimes in one AWS account and region, with paged inventory and freshness. Configuration does not establish execution or MCP invocation.", category: "cloud-ai", connectorTypes: ["aws_agentcore_inventory_v1"] },
  { schemaId: "route53_resolver", title: "Route 53 Resolver logs", vendorIdentifier: "aws", description: "Discover AI destination queries from existing AWS Resolver logs. Cache hits are absent; DNS queries do not establish AI usage.", category: "internet-security", connectorTypes: ["aws_route53_resolver_v1"] },
  { schemaId: "github_inventory", title: "GitHub Apps & Copilot seats", vendorIdentifier: "github_copilot", description: "Installed AI app candidates and optional billed Copilot seat assignments in one GitHub.com organization. Inventory does not establish usage.", category: "saas", connectorTypes: ["github_inventory_v1"] },
  { schemaId: "teams_inventory", title: "Microsoft Teams app inventory", vendorIdentifier: "teams", description: "Installed AI application candidates in teams and optional personal user scopes. Installation does not establish usage.", category: "saas", connectorTypes: ["teams_inventory_v1"] },
  { schemaId: "generic_saas_inventory", title: "SaaS inventory metadata", vendorIdentifier: "saas", description: "Import authorized app installations, seat assignments and configured agent resources with explicit collection completeness. Inventory does not establish usage.", category: "saas", connectorTypes: ["generic_saas_inventory_v1"] },
  { schemaId: "generic_dns", title: "Corporate DNS logs", vendorIdentifier: "dns", description: "Import or forward metadata from your existing resolvers, with explicit producer identities and network scopes. No endpoint installation.", category: "internet-security", connectorTypes: ["generic_dns_logs_v1"] },
  { schemaId: "generic_proxy", title: "Corporate proxy logs", vendorIdentifier: "proxy", description: "Import or forward existing proxy metadata with source-reported device and authenticated-user evidence. Host contact does not establish inference or MCP invocation.", category: "internet-security", connectorTypes: ["generic_proxy_logs_v1"] },
  { schemaId: "cloudflare_mcp", title: "Cloudflare MCP Portal logs", vendorIdentifier: "cloudflare", description: "Import or stream MCP Portal Logpush metadata: upstream server, reported tools and authenticated user. Separate from AI Gateway model logs.", category: "mcp", connectorTypes: ["cloudflare_mcp_portal_v1"] },
  { schemaId: "kong_mcp", title: "Kong MCP audit logs", vendorIdentifier: "kong", description: "Import or stream ai.mcp RPC and denied-tool audit metadata. Tool arguments, payloads and responses are discarded.", category: "mcp", connectorTypes: ["kong_mcp_audit_v1"] },
  { schemaId: "mcpx", title: "MCPX audit logs", vendorIdentifier: "mcpx", description: "Import or stream Lunar.dev MCPX tool_used and server-added audit events. Consumer tags remain client hints, not people.", category: "mcp", connectorTypes: ["mcpx_audit_v1"] },
  { schemaId: "docker_mcp", title: "Docker MCP inventory", vendorIdentifier: "docker", description: "Import a metadata-only projection of existing Docker MCP server configuration. Configuration does not prove a tool was invoked.", category: "mcp", connectorTypes: ["docker_mcp_inventory_v1"] },
  { schemaId: "iru_inventory", title: "Iru device inventory", vendorIdentifier: "iru", description: "Device and user identities plus AI-capable installed applications from the existing Iru API, with coverage and freshness.", category: "mdm", connectorTypes: ["iru_inventory_v1"] },
  { schemaId: "addigy_inventory", title: "Addigy device inventory", vendorIdentifier: "addigy", description: "Device and user identities plus AI-capable installed applications, with software collection coverage. Installation does not establish AI usage.", category: "mdm", connectorTypes: ["addigy_inventory_v1"] },
  { schemaId: "entra_oauth", title: "Microsoft Entra OAuth discovery", vendorIdentifier: "entra", description: "AI-capable application candidates, delegated and app-only grants, and optional user sign-ins. Consent and sign-ins do not establish AI usage.", category: "identity", connectorTypes: ["entra_oauth_v1"] },
  { schemaId: "okta_oauth", title: "Okta application discovery", vendorIdentifier: "okta", description: "AI application candidates across OIDC, SAML and other sign-on protocols, with separate OAuth consent and refresh-token metadata.", category: "identity", connectorTypes: ["okta_oauth_v1"] },
  { schemaId: "google_workspace_oauth", title: "Google Workspace OAuth discovery", vendorIdentifier: "google_workspace", description: "Per-user OAuth grants and aggregated AI application candidates. Consent does not establish installation or AI usage.", category: "identity", connectorTypes: ["google_workspace_oauth_v1"] },
  { schemaId: "intune_inventory", title: "Microsoft Intune inventory", vendorIdentifier: "intune", description: "Device and user identities plus AI-capable installed applications, with collection coverage and freshness. Installation does not establish AI usage.", category: "mdm", connectorTypes: ["intune_inventory_v1"] },
  { schemaId: "jamf_inventory", title: "Jamf Platform inventory", vendorIdentifier: "jamf", description: "Device and user identities plus AI-capable installed applications, with software collection coverage. Installation does not establish AI usage.", category: "mdm", connectorTypes: ["jamf_inventory_v1"] },

  { schemaId: "gemini_agents", title: "Gemini AI Studio Managed Agents", vendorIdentifier: "gemini", description: "Discover agents saved in Google AI Studio through the Gemini Agents API.", category: "ai-platforms", connectorTypes: ["gemini_agents_api_v1"] },
  { schemaId: "claude_agents", title: "Claude Managed Agents", vendorIdentifier: "anthropic", description: "Discover saved agents, configured models and archived state from a Claude workspace.", category: "ai-platforms", connectorTypes: ["claude_agents_api_v1"] },
  { schemaId: "openai_agents", title: "OpenAI Agents", vendorIdentifier: "openai", description: "Discover saved agents and their configured models from an OpenAI project.", category: "ai-platforms", connectorTypes: ["openai_agents_api_v1"] },
  { schemaId: "servicenow_agents", title: "ServiceNow AI Agents", vendorIdentifier: "servicenow", description: "Inventory AI Agent Studio agents, active state and creator via the read-only Table API.", category: "ai-platforms", connectorTypes: ["servicenow_agents_api_v1"] },
  { schemaId: "n8n_agents", title: "n8n AI workflows", vendorIdentifier: "n8n", description: "Inventory AI agent nodes, MCP server triggers and AI workflows. Ordinary workflows are discarded.", category: "ai-platforms", connectorTypes: ["n8n_agents_api_v1"] },
  { schemaId: "copilot_studio_agents", title: "Microsoft Copilot Studio", vendorIdentifier: "copilot", description: "Inventory Copilot Studio agents and configured state from the environment's Dataverse API.", category: "ai-platforms", connectorTypes: ["copilot_studio_agents_api_v1"] },
  { schemaId: "langgraph_agents", title: "LangSmith / LangGraph agents", vendorIdentifier: "langgraph", description: "Inventory assistants and graphs from an authorized LangGraph deployment. No runs or conversation state are read.", category: "ai-platforms", connectorTypes: ["langgraph_agents_api_v1"] },
  { schemaId: "dify_agents", title: "Dify AI applications", vendorIdentifier: "dify", description: "Inventory one AI agent or workflow application per app-scoped API key. Add a connection for each application.", category: "ai-platforms", connectorTypes: ["dify_agents_api_v1"] },
  { schemaId: "defender_stream", title: "Defender event stream", vendorIdentifier: "microsoft", description: "Discover endpoint agents, parent processes and local MCP servers from Defender Streaming API events.", category: "endpoint-security", connectorTypes: ["microsoft_defender_stream_v1"] },
  {
    schemaId: "aws_bedrock",
    title: "AWS Bedrock & SageMaker",
    vendorIdentifier: "aws",
    description: "Discover Bedrock and SageMaker inventory plus successful Bedrock model invocations from CloudTrail.",
    category: "cloud-ai",
    connectorTypes: [
      "aws_managed_ai_inventory_api_v1",
      "aws_managed_ai_inventory_file_v1",
    ],
  },
  {
    schemaId: "aws_vpc_flow_logs",
    title: "AWS VPC Flow Logs",
    vendorIdentifier: "aws",
    description: "Read VPC network-flow metadata from a dedicated CloudWatch Logs group.",
    category: "infrastructure",
    connectorTypes: ["aws_vpc_flow_api_v1", "aws_vpc_flow_fixture_v1"],
  },
  {
    schemaId: "azure_vnet_flow_logs",
    title: "Azure VNet Flow Logs",
    vendorIdentifier: "azure",
    description: "Read virtual-network flow metadata from an Azure Log Analytics workspace.",
    category: "infrastructure",
    connectorTypes: ["azure_vnet_flow_api_v1", "azure_vnet_flow_fixture_v1"],
  },
  {
    schemaId: "gcp_vpc_flow_logs",
    title: "Google Cloud VPC Flow Logs",
    vendorIdentifier: "gcp",
    description: "Read VPC network-flow metadata from Google Cloud Logging.",
    category: "infrastructure",
    connectorTypes: ["gcp_vpc_flow_api_v1", "gcp_vpc_flow_fixture_v1"],
  },
  {
    schemaId: "azure_openai",
    title: "Azure OpenAI & Foundry",
    vendorIdentifier: "azure",
    description: "Discover Azure OpenAI and Foundry deployments plus request usage from a scoped Log Analytics workspace.",
    category: "cloud-ai",
    connectorTypes: [
      "azure_managed_ai_inventory_api_v1",
      "azure_managed_ai_inventory_file_v1",
    ],
  },
  {
    schemaId: "gcp_vertex",
    title: "Google Vertex AI",
    vendorIdentifier: "gcp",
    description: "Discover Vertex AI models and endpoints plus model invocations from scoped Data Access audit logs.",
    category: "cloud-ai",
    connectorTypes: [
      "gcp_vertex_ai_inventory_api_v1",
      "gcp_vertex_ai_inventory_file_v1",
    ],
  },
  {
    schemaId: "ai_gateway",
    title: "Cloudflare AI Gateway",
    vendorIdentifier: "cloudflare",
    description: "Discover configured providers, usage, and reported request/response sizes from Cloudflare AI Gateway. User and device attribution requires explicitly supplied custom log metadata.",
    category: "ai-gateways",
    connectorTypes: [
      "cloudflare_ai_gateway_api_v1",
      "cloudflare_ai_gateway_file_v1",
    ],
  },
  {
    schemaId: "litellm",
    title: "LiteLLM Router Gateway",
    vendorIdentifier: "litellm",
    description: "Discover model groups and capture request-level provider/model usage, assigned users, source IPs, and sanitized upstream endpoints from a LiteLLM proxy.",
    category: "ai-gateways",
    connectorTypes: [
      "litellm_model_groups_api_v1",
      "litellm_model_groups_file_v1",
    ],
  },
  {
    schemaId: "rapid7_edr",
    title: "Rapid7 EDR",
    vendorIdentifier: "rapid7",
    description: "Continuously discover AI service access from InsightIDR DNS Query logs, with source-supplied user and endpoint attribution.",
    category: "endpoint-security",
    connectorTypes: ["rapid7_edr_insightidr_api_v1"],
  },
  {
    schemaId: "rapid7_processes",
    title: "Rapid7 Process Start",
    vendorIdentifier: "rapid7",
    description: "Discover AI and MCP process-start candidates from existing InsightIDR Endpoint Activity logs. Starts do not establish inference or current liveness.",
    category: "endpoint-security",
    connectorTypes: ["rapid7_process_start_api_v1"],
  },
  {
    schemaId: "netskope",
    title: "Netskope",
    vendorIdentifier: "netskope",
    description: "Continuously discover AI service access from Netskope page or application events, with user and device attribution when supplied.",
    category: "internet-security",
    connectorTypes: ["netskope_events_api_v1"],
  },
  {
    schemaId: "crowdstrike_edr",
    title: "CrowdStrike Falcon EDR",
    vendorIdentifier: "crowdstrike",
    description: "Discover endpoint access to registry-recognized AI services from Falcon EDR DNS, network and process telemetry, naming the application behind each lookup, with user and endpoint attribution when supplied.",
    category: "endpoint-security",
    connectorTypes: ["crowdstrike_edr_ngsiem_api_v1"],
  },
  {
    schemaId: "zscaler",
    title: "Zscaler ZIA / NSS",
    vendorIdentifier: "zscaler",
    description: "Import ZIA NSS web-log exports or forward Cloud NSS continuously to an authenticated Tally receiver. Delivery setup runs on Tally infrastructure.",
    category: "internet-security",
    connectorTypes: ["zscaler_zia_nss_web_v1"],
  },
  {
    schemaId: "zt_gateway",
    title: "Cloudflare Zero Trust Gateway",
    vendorIdentifier: "cloudflare",
    description: "Pull aggregate Gateway HTTP and DNS analytics by default, with optional HTTP metadata and sent/received byte counters from network-session Logpush.",
    category: "internet-security",
    connectorTypes: ["cloudflare_zero_trust_gateway_v1"],
  },
  {
    schemaId: "nextdns",
    title: "NextDNS Live Analytics",
    vendorIdentifier: "nextdns",
    description: "Continuous DNS query stream and SaaS domain tracking.",
    category: "internet-security",
    connectorTypes: ["nextdns_logs_api_v1", "nextdns_csv_v1"],
  },
  {
    schemaId: "palo_alto",
    title: "Palo Alto Networks",
    vendorIdentifier: "palo_alto",
    description: "Import Strata traffic/URL exports or forward gzip JSON continuously to an authenticated Tally receiver. Combined feeds require producer, log type and sequence identity on every record.",
    category: "internet-security",
    connectorTypes: ["palo_alto_strata_https_v1"],
  },
  {
    schemaId: "casb_api",
    title: "Cloudflare CASB",
    vendorIdentifier: "cloudflare",
    description: "Discover SaaS integrations from Cloudflare One CASB.",
    category: "saas",
    connectorTypes: [
      "cloudflare_casb_integrations_api_v1",
      "cloudflare_casb_integrations_file_v1",
    ],
  },
  {
    schemaId: "kubernetes",
    title: "Kubernetes Cluster Discovery",
    vendorIdentifier: "kubernetes",
    description: "Agentless read-only workload and local model discovery.",
    category: "infrastructure",
    connectorTypes: [
      "kubernetes_api_discovery_pull_v1",
      "kubernetes_api_discovery_file_v1",
    ],
  },
  {
    schemaId: "microsoft_defender",
    title: "Microsoft Defender EDR",
    vendorIdentifier: "microsoft",
    description: "Collect network events, process-start candidates and device inventory independently from existing Defender telemetry.",
    category: "endpoint-security",
    connectorTypes: ["microsoft_defender_edr_api_v1"],
  },
  {
    schemaId: "cato_networks",
    title: "Cato Networks",
    vendorIdentifier: "cato_networks",
    description: "Observe network flows and security events from Cato SASE Cloud.",
    category: "internet-security",
    connectorTypes: ["cato_networks_api_v1"],
  },
];

export function getConnectorDefinitionBySchemaId(
  schemaId: ConnectorSchemaId,
): ConnectorDefinition {
  const definition = CONNECTOR_CATALOG.find((item) => item.schemaId === schemaId);
  if (!definition) throw new Error(`Unknown connector schema: ${schemaId}`);
  return definition;
}

export function getConnectorDefinitionByType(
  connectorType: string,
): ConnectorDefinition | undefined {
  return CONNECTOR_CATALOG.find((item) => item.connectorTypes.includes(connectorType));
}

export function connectorTypeLabel(connectorType: string): string {
  return getConnectorDefinitionByType(connectorType)?.title ?? humanizeConnectorType(connectorType);
}

export function connectorFriendlyName(
  connector: { friendly_name: string | null },
): string {
  return connector.friendly_name?.trim() || "Unnamed connection";
}

function humanizeConnectorType(connectorType: string): string {
  const acronyms: Record<string, string> = {
    ai: "AI",
    api: "API",
    aws: "AWS",
    casb: "CASB",
    dns: "DNS",
    gcp: "GCP",
    http: "HTTP",
    https: "HTTPS",
    nss: "NSS",
    vpc: "VPC",
    zia: "ZIA",
  };

  return connectorType
    .replace(/_v\d+$/, "")
    .split("_")
    .filter(Boolean)
    .map((part) => acronyms[part] ?? `${part.charAt(0).toUpperCase()}${part.slice(1)}`)
    .join(" ");
}

export function normalizeConnectorCategory(value: string | null | undefined): ConnectorCategoryId | undefined {
  if (value === "managed-agents") return "ai-platforms";
  return CONNECTOR_CATEGORIES.find(category => category.id === value)?.id;
}
