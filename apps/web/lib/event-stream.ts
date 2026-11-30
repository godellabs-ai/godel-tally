import { formatDateTime } from "./datetime";
import type { McpDecision } from "./mcp";
export interface EventWorkload {
  namespace_name?: string; workload_name?: string; workload_kind?: string; runtime_image?: string;
}
export interface EventObservation {
  saas_inventory?: SaasInventoryObservation;
  oauth?: OAuthObservation;
  observation_id: string;
  observed_at: string;
  received_at: string;
  kind: string;
  connector: { instance_id: string; connector_type: string; source_lineage_id?: string };
  actor?: {
    hostname?: string; source_ip?: string; additional_source_ips?: string[]; device_key?: string;
    identity?: { email?: string; source_subject?: string; source_subject_kind?: string; subject_key?: string; display_label?: string; authority?: string; directory_key?: string; application_key?: string };
    request_client?: { name?: string; agent_id?: string }; workload?: EventWorkload;
  };
  destination?: { host?: string; ip?: string; port?: number; path_prefix?: string };
  service?: { declared_model_id?: string; tls_server_name?: string; vendor_application_id?: string; ai_request?: boolean };
  network?: { protocol?: string; source_port?: number; destination_port?: number; bytes_sent?: number; bytes_received?: number; request_count?: number; direction?: string };
  cloud?: { provider?: string; provider_service?: string; region?: string; resource_kind?: string; lifecycle_state?: string; usage_kind?: string; account_key?: string; scope_key?: string; resource_key?: string };
  workload?: EventWorkload;
  process?: { executable?: string; pid?: string; unique_id?: string; started_at?: string; parent_executable?: string; parent_pid?: string; parent_unique_id?: string };
  inventory?: { user_role?: string; device_key_kind?: string };
  agent?: { key?: string; name?: string; platform?: string; kind?: string; state?: string; process_id?: string; parent_key?: string; parent_name?: string; identity_kind?: string; attribution_confidence?: string; attribution_basis?: string };
  software?: { key: string; source_id: string; name: string; version: string | null; publisher: string | null; bundle_id: string | null; signature_id: string; signature_version: string; match_basis: string; reported_at: string | null };
  mcp?: { server_key: string; server_name: string; catalog_id?: string; evidence: string; method?: string; tool_name?: string };
  saas?: { tenant_key?: string; application_key?: string; capability_state?: string; sanction_status?: string };
  outcome?: { action?: string; result?: string; response_code?: string };
  source?: { type: string; source_record_id?: string; probe_id?: string };
}
export const authorizationFilters = [
  { value: "all", label: "All" },
  { value: "unsanctioned", label: "Unsanctioned" },
  { value: "authorization_queue", label: "Authorization Queue" },
  { value: "sanctioned", label: "Sanctioned" },
] as const;
export type EventAuthorizationStatus = typeof authorizationFilters[number]["value"];
export type EventStatus = Exclude<EventAuthorizationStatus, "all"> | "installation" | "oauth_configuration" | "application_configuration" | "token_metadata" | "authentication" | "process_start" | "saas_inventory";
export interface EventRegistryEntity { id: string; name: string; key: string; sanctioned: boolean | null }
export interface EventFindingContext {
  observation_id: string; finding_id: string; evidence_kind: string; status: EventStatus;
  provider: EventRegistryEntity; model: EventRegistryEntity | null; model_version: string | null;
}
export interface EventStreamResponse {
  items: EventObservation[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  snapshot: number;
  sources: Array<{ connector_id: string; label: string }>;
  findings: EventFindingContext[];
  identities?: Record<string, EventIdentityContext>;
  mcp_decisions?: Record<string, McpDecision>;
  software_states?: Record<string, SoftwareContext>;
  saas_inventory_states?: Record<string, SaasInventoryContext>;
  oauth_states?: Record<string, OAuthContext>;
}
export interface DirectoryContext {
  status: "matched" | "ambiguous"; basis: string; scope: "current_directory_profile"; request_actor_inferred: false;
  profile: { user_id: string; connection_id: string; directory: string; user_name: string; display_name: string | null; department: string | null; organization: string | null; updated_at: string; groups: Array<{id: string; name: string}> } | null;
}
export interface EventIdentityContext {
  resource?: ResourceIdentityContext | null;
  directory?: DirectoryContext | null;
  source_user_id?: string | null;
  device: { device_id: string | null; hostname: string | null; status: "observed" | "correlated" | "ambiguous" | "unresolved"; reason: string; evidence: string[]; rule: string };
  process?: { status: string; process?: EventObservation["process"]; reason?: string; observation_id?: string } | null;
  related_users: Array<{ user_id: string; role: string; status: string; valid_from: string; valid_until?: string | null; observation_id: string; connector_instance_id: string; directory?: DirectoryContext | null; identity?: NonNullable<EventObservation["actor"]>["identity"] | null }>;
  request_actor_inferred: false;
}
export interface ResourceIdentityContext {
  status: "correlated" | "ambiguous" | "unresolved";
  reason: string; rule: string; truncated: boolean; request_actor_inferred: false;
  candidates: Array<{
    identity: NonNullable<NonNullable<EventObservation["actor"]>["identity"]>;
    role: string; connector_instance_id: string; observation_id: string;
    connector: EventObservation["connector"]; source: unknown;
    observed_at: string; valid_until: string; directory?: DirectoryContext | null;
  }>;
}
export interface SoftwareContext { state: string; collection_status: string; last_attempt: string | null; last_complete: string | null; as_of: string }
export interface EventRow { saas_inventory?: SaasInventoryContext; oauth?: OAuthContext; software?: SoftwareContext; event: EventObservation; findings: EventFindingContext[]; connector: string; mcp?: McpDecision }
export const eventKinds = ["saas_inventory", "oauth_inventory", "oauth_sign_in","software_inventory", "process_start", "agent_activity", "dns_query", "http_metadata", "network_flow", "network_mapping", "scan_fingerprint", "cloud_resource", "cloud_usage", "saas_capability", "kubernetes_resource", "registry_pull", "connector_health"];
const labels: Record<string, string> = {
  saas_inventory: "SaaS inventory", saas_application: "Installed SaaS app", saas_seat: "Assigned seat", managed_agent_inventory: "Configured agent",
  collecting: "Collecting", collection_in_progress: "Collection in progress", collection_incomplete: "Collection incomplete", snapshot_page: "Collection page", collection_progress: "Collection progress", principal_traversal: "Directory traversal",
  application_configuration: "Application configuration", identity_application: "Identity application", oauth_token: "Refresh-token metadata", token_metadata: "Refresh-token metadata", token_expired: "Token expired", oauth2: "OAuth 2.0", open_id_connect: "OpenID Connect", saml11: "SAML 1.1", saml2: "SAML 2.0", ws_federation: "WS-Federation",
  installation: "Installation evidence", oauth_configuration: "OAuth configuration", authentication: "Authentication", reported_present: "Reported present", explicitly_revoked: "Explicitly revoked", application_no_longer_reported: "Application no longer reported", sign_in_succeeded: "Sign-in succeeded", sign_in_failed: "Sign-in failed", collection_status: "Collection status", oauth_application: "OAuth application", oauth_grant: "OAuth grant",
  identification_changed: "Identification rules changed", software_inventory: "Software installation reported", reported_installed: "Reported installed", no_longer_reported: "No longer reported", device_no_longer_reported: "Device no longer reported", stale: "Stale inventory", source_deleted: "Source deleted", source_disabled: "Source disabled",
  authorization_queue: "Authorization Queue",
  cloud_iam: "Cloud IAM",
  openai: "OpenAI", anthropic: "Anthropic", claude: "Claude", gemini: "Gemini", google_ai: "Google AI",
  servicenow: "ServiceNow", copilot_studio: "Microsoft Copilot Studio", dify: "Dify", n8n: "n8n",
  http_metadata: "HTTP activity", dns_query: "DNS lookup", network_flow: "Network traffic", network_mapping: "Network mapping",
  process_start: "Process start reported", agent_activity: "Agent activity", cloud_resource: "Resource discovered", cloud_usage: "Cloud activity", scan_fingerprint: "Service discovered",
  saas_capability: "AI capability", kubernetes_resource: "Workload discovered", registry_pull: "Image pulled", connector_health: "Connector health",
  langchain: "LangChain", langgraph: "LangGraph", opencode: "OpenCode", claude_code: "Claude Code", codex: "Codex", cursor: "Cursor",
  openai_python: "OpenAI Python SDK", openai_node: "OpenAI Node SDK", curl: "curl", aws: "AWS", gcp: "Google Cloud", azure: "Azure",
  aws_bedrock: "Amazon Bedrock", aws_sagemaker: "Amazon SageMaker", azure_openai: "Azure OpenAI", azure_ai_foundry: "Azure AI Foundry", gcp_vertex_ai: "Vertex AI",
};
export const eventLabel = (value: string) => labels[value] ?? value.replaceAll("_", " ").replace(/^./, char => char.toUpperCase());
export const unique = (values: (string | undefined | null)[]) => [...new Set(values.filter((value): value is string => Boolean(value)))];
export const eventStatus = (row: EventRow): EventStatus => row.event.saas_inventory ? "saas_inventory" : row.event.kind === "process_start" ? "process_start" : row.event.oauth ? row.event.oauth.evidence.type === "sign_in" ? "authentication" : row.event.oauth.evidence.type === "token_metadata" ? "token_metadata" : row.event.oauth.application?.client_id === null ? "application_configuration" : "oauth_configuration" : row.event.software ? "installation" : row.event.mcp ? row.mcp?.sanctioned == null ? "authorization_queue" : row.mcp.sanctioned ? "sanctioned" : "unsanctioned" : row.findings.some(f => f.status === "unsanctioned") ? "unsanctioned" : !row.findings.length || row.findings.some(f => f.status === "authorization_queue") ? "authorization_queue" : "sanctioned";
export const eventPerson = (event: EventObservation) => event.actor?.identity?.email ?? event.actor?.identity?.source_subject ?? event.actor?.identity?.display_label;
export const sourceAddresses = (event: EventObservation) => unique([event.actor?.source_ip, ...(event.actor?.additional_source_ips ?? [])]);
export const eventDestination = (event: EventObservation) => event.destination?.host ?? event.service?.tls_server_name ?? event.destination?.ip;
export const eventProviders = (row: EventRow) => row.event.saas_inventory ? [row.event.saas_inventory.evidence.type === "record" ? row.event.saas_inventory.evidence.value.application.name : eventLabel(row.event.saas_inventory.dataset)] : row.event.oauth ? [row.event.oauth.application?.name ?? eventLabel(row.event.oauth.dataset)] : row.event.software ? [row.event.software.name] : row.event.mcp ? [row.event.mcp.server_name] : unique(row.findings.map(f => f.provider.name));
export const eventModels = (row: EventRow) => row.event.saas_inventory || row.event.kind === "process_start" || row.event.oauth || row.event.software || row.event.mcp || row.event.kind === "network_flow" && !row.event.service?.declared_model_id ? [] : unique([...row.findings.map(f => f.model?.name), ...(!row.findings.some(f => f.model) ? [row.event.service?.declared_model_id] : [])]);
export function eventActivity(row: EventRow) {
  const event = row.event;
  if (event.saas_inventory) return event.saas_inventory.evidence.type === "record" ? eventLabel(event.saas_inventory.evidence.value.type) + " reported" : "SaaS collection status";
  if (event.kind === "process_start") return "Process start reported";
  if (event.oauth) return event.oauth.evidence.type === "sign_in" ? event.oauth.evidence.succeeded ? "Sign-in succeeded" : "Sign-in failed" : event.oauth.evidence.type === "grant" ? "OAuth consent reported" : event.oauth.evidence.type === "token_metadata" ? "Refresh-token metadata reported" : ["snapshot", "snapshot_page", "collection_progress"].includes(event.oauth.evidence.type) ? "Application collection status" : event.oauth.application?.client_id === null ? "Application configuration reported" : "OAuth application reported";
  if (event.software) return "Software installation reported";
  if (event.mcp) return ({ tool_call: "MCP tool call", tool_denied: "MCP tool request denied", tool_listed: "MCP tool advertised", configuration: "MCP configuration", process_signature: "MCP process observed", catalog_contact: "MCP catalog contact", path_heuristic: "Possible MCP contact", protocol: "MCP protocol activity" }[event.mcp.evidence] ?? "MCP evidence");
  if (["cloud_resource", "kubernetes_resource", "scan_fingerprint", "saas_capability", "network_mapping", "registry_pull", "connector_health"].includes(event.kind)) return eventLabel(event.kind);
  if (event.service?.ai_request || row.findings.some(f => f.evidence_kind === "ai_usage")) return "AI request";
  return eventLabel(event.kind);
}
export function authorizationReason(row: EventRow) {
  if (row.event.saas_inventory) return "Installation, assignment and configuration do not establish execution, AI requests or MCP invocation. Associated subjects are not request actors.";
  if (row.event.oauth) return "Application configuration, consent, token metadata and authentication do not establish AI requests, enabled AI features, or Tally authorization. Application names and domains are source-reported identification evidence, not publisher verification.";
  if (row.event.software) return "Installation identifies an AI-capable application. It does not establish enabled AI features, execution, or a sanctioned provider.";
  if (row.event.mcp) return `MCP authorization ${row.mcp?.decision_source === "tool_override" ? "uses a tool override" : "inherits the server decision"} in AI Registry → MCP. ${eventStatus(row) === "authorization_queue" ? "An admin decision is required." : "Tally records this decision; the external gateway enforces access."}`;
  const rejected = unique(row.findings.flatMap(f => [f.provider.sanctioned === false ? f.provider.name : null, f.model?.sanctioned === false ? f.model.name : null]));
  if (rejected.length) return `${rejected.join(", ")} ${rejected.length === 1 ? "is" : "are"} marked unsanctioned in AI Registry.`;
  if (!row.findings.length) return "This event has no linked provider or model decision yet. Review the destination and source evidence to identify the AI service.";
  if (eventStatus(row) === "authorization_queue") return "A linked provider or model is awaiting an authorization decision in AI Registry.";
  return "The linked provider and model decisions permit this usage in AI Registry.";
}
export function eventHandoff(row: EventRow) {
  const e = row.event;
  if (e.saas_inventory) {
    const p = e.saas_inventory, record = p.evidence.type === "record" ? p.evidence.value : null;
    return ["SaaS inventory investigation", eventActivity(row), authorizationReason(row), `Observed: ${e.observed_at}`, `Tenant: ${p.tenant_id}`, `Scope: ${p.scope_kind} / ${p.scope_id}`, `Application: ${record?.application.name ?? "Collection status"}`, `Resource: ${record?.source_id ?? "None"}`, `State: ${row.saas_inventory?.state ?? "unknown"}`, `Collection: ${row.saas_inventory?.collection_status ?? "not_collected"}`, `Connector: ${row.connector}`, `Event ID: ${e.observation_id}`].join("\n");
  }
  if (e.oauth) {
    const oauth = e.oauth, evidence = oauth.evidence;
    const principal = evidence.type === "grant" || evidence.type === "sign_in" || evidence.type === "token_metadata" ? evidence.principal : undefined;
    return [oauth.application?.client_id === null ? "Application evidence investigation" : "OAuth evidence investigation",`Evidence: ${eventActivity(row)}`,authorizationReason(row),`Observed: ${formatDateTime(e.observed_at)} (${e.observed_at})`,`Provider: ${eventLabel(oauth.provider)}`,`Tenant: ${oauth.tenant_id}`,`Dataset: ${eventLabel(oauth.dataset)}`,
      ...(oauth.application ? [`Application: ${oauth.application.name}`,`Source application ID: ${oauth.application.source_id}`,`Protocol: ${oauth.application.protocol ? eventLabel(oauth.application.protocol) : "Not reported"}`,...(oauth.application.client_id ? [`Client ID: ${oauth.application.client_id}`] : []),`Identification: ${oauth.application.signature_id} · ${oauth.application.signature_version} · ${eventLabel(oauth.application.match_basis)}`] : []),
      ...(principal ? [`${evidence.type === "grant" ? "Consent subject (not request actor)" : evidence.type === "token_metadata" ? "Token subject (not request actor)" : "Sign-in principal"}: ${eventLabel(principal.kind)} · ${principal.identity?.email ?? principal.source_id}`] : []),
      ...(evidence.type === "grant" || evidence.type === "token_metadata" ? [`Permissions: ${evidence.permissions.join(", ") || "None reported"}`] : []),
      ...(evidence.type === "token_metadata" ? [`Issuer: ${evidence.issuer}`,`Reported token status: ${eventLabel(evidence.reported_status)}`,`Token expires: ${evidence.expires_at ?? "Not reported"}`] : []),
      ...(row.oauth ? [`Pages collected: ${row.oauth.pages ?? 0}`, `Records examined: ${row.oauth.examined ?? 0}`, `Matching records: ${row.oauth.matched ?? 0}`, `Last complete: ${row.oauth.last_complete ? formatDateTime(row.oauth.last_complete) : "Not recorded"}`] : []),
      `Collection: ${eventLabel(row.oauth?.collection_status ?? "not_collected")}`,`State: ${eventLabel(row.oauth?.state ?? "unknown")}`,`Connector: ${row.connector}`,`Event ID: ${e.observation_id}`].join("\n");
  }
  return ["AI activity investigation", `Authorization: ${authorizationFilters.find(f => f.value === eventStatus(row))?.label ?? eventLabel(eventStatus(row))}`, authorizationReason(row),
    `Observed: ${formatDateTime(e.observed_at)} (${e.observed_at})`, `Person: ${eventPerson(e) ?? "Not identified by source"}`,
    `Hostname: ${e.actor?.hostname ?? "Not reported"}`, `Source IP: ${sourceAddresses(e).join(", ") || "Not reported"}`,
    `AI provider: ${eventProviders(row).join(", ") || "Not identified"}`, `Model: ${eventModels(row).join(", ") || "Not reported"}`,
    `Destination: ${eventDestination(e) ?? "Not reported"}${e.destination?.port ? `:${e.destination.port}` : ""}`,
    `Activity: ${eventActivity(row)}`, `Connector: ${row.connector}`, `Source action: ${e.outcome?.action ?? "Not reported"}`,
    ...(e.mcp ? [`MCP server: ${e.mcp.server_name}`, `MCP tool: ${e.mcp.tool_name ?? "Not reported"}`, `MCP evidence: ${eventLabel(e.mcp.evidence)}`] : []),
    `Source result: ${e.outcome?.result ?? "Not reported"}`, `Event ID: ${e.observation_id}`,
    ...(e.source?.source_record_id ? [`Source record ID: ${e.source.source_record_id}`] : []),
    "Review with the device, network, or application owner. Enforcement is performed in the external system.",
  ].join("\n");
}

export interface OAuthPrincipal { kind: "user" | "service_principal" | "tenant"; source_id: string; identity: NonNullable<EventObservation["actor"]>["identity"] | null }
export interface OAuthObservation {
  collection_run_id?: string | null;
  provider: string; tenant_id: string; dataset: string; scope_key: string; entity_key: string | null; application_key: string | null;
  parent_application: { scope_key: string; entity_key: string } | null;
  application: { source_id: string; client_id: string | null; protocol?: string | null; name: string; publisher: string | null; enabled: boolean | null; signature_id: string; signature_version: string; match_basis: string } | null;
  evidence: { type: "application" } | { type: "grant"; source_id: string; principal: OAuthPrincipal; resource_id: string | null; permissions: string[]; revoked_at: string | null; reported_status?: "active" | "revoked" | null } | { type: "token_metadata"; source_id: string; principal: OAuthPrincipal; issuer: string; permissions: string[]; created_at: string | null; expires_at: string | null; reported_status: "active" | "revoked" } | { type: "sign_in"; source_id: string; principal: OAuthPrincipal; resource_id: string | null; succeeded: boolean; error_code: number | null } | ({ type: "snapshot" } & OAuthSnapshot) | { type: "snapshot_page"; run_id: string; scope_role: string; page_number: number; final_page: boolean; snapshot: OAuthSnapshot } | { type: "collection_progress"; run_id: string; sequence: number; status: string; scope_pages: number };
}
export interface OAuthSnapshot { status: string; entity_keys: string[]; examined: number; signature_version: string; window_start: string | null; window_end: string | null }
export interface OAuthContext extends SoftwareContext { parent_state: string | null; window_start: string | null; window_end: string | null; run_id?: string | null; scope_role?: string | null; pages?: number; examined?: number; matched?: number }

export interface SaasInventorySubject { kind: string; source_id: string; identity: NonNullable<EventObservation["actor"]>["identity"] | null }
export interface SaasInventoryApplication { source_id:string; name:string; publisher:string|null; version:string|null; signature_id:string; signature_version:string; match_basis:string }
export type SaasInventoryRecord = { source_id:string; application:SaasInventoryApplication; status:string } & (
  {type:"application_installation"; subject:SaasInventorySubject|null; created_at:string|null; updated_at:string|null} |
  {type:"seat_assignment"; subject:SaasInventorySubject; plan:string|null; assigned_at:string|null; pending_cancellation_date:string|null} |
  {type:"managed_agent"; name:string; kind:string; configured_model:string|null; updated_at:string|null});
export interface SaasInventoryObservation {
  provider:string; tenant_id:string; collection_run_id:string; dataset:string; scope_kind:string; scope_id:string; scope_key:string; entity_key:string|null; application_key:string|null;
  evidence: {type:"record"; value:SaasInventoryRecord} | {type:"snapshot_page"; value:{page_number:number; final_page:boolean; snapshot:{status:string; examined:number; entity_keys:string[]}}} | {type:"collection_progress"; value:{sequence:number; status:string; scope_pages:number}};
}
export interface SaasInventoryContext {state:string; collection_status:string; last_attempt:string|null; last_complete:string|null; run_id:string|null; pages:number; examined:number; matched:number; as_of:string}
