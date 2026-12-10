import { hostBearerToken, hostSuppliesBearerToken } from "./host-auth";
import { authFetch, returnToSignIn } from "./session";
export { returnToSignIn } from "./session";

export interface TallyOverviewSummary {
  providers_observed: number;
  models_observed: number;
  unsanctioned: number;
  authorization_queue: number;
  sanctioned: number;
  users: number;
  hosts: number;
  connectors: number;
  last_used_at: string | null;
}

export interface RegistryProvider {
  provider_id: string;
  key: string;
  name: string;
  category: "direct_provider" | "managed_platform" | "ai_gateway" | "local_runtime" | "inference_server" | "enterprise_application";
  country_code: string | null;
  catalog: boolean;
  sanctioned: boolean | null;
  /** Still Tally's built-in decision; false once someone changed it. */
  sanction_default?: boolean;
  model_count: number;
  finding_count: number;
  last_used_at: string | null;
}

export interface RegistryModel {
  model_id: string;
  key: string;
  name: string;
  family: string;
  country_code: string | null;
  modalities: string[];
  capabilities: string[];
  catalog: boolean;
  sanctioned: boolean | null;
  sanction_default?: boolean;
  provider_ids: string[];
  provider_names: string[];
  finding_count: number;
  last_used_at: string | null;
}

export interface GovernanceFinding {
  finding_id: string;
  status: "unsanctioned" | "authorization_queue" | "sanctioned";
  violation_reasons: string[];
  evidence_kind: "ai_usage" | "network_activity" | "resource_discovery";
  provider: RegistryProvider;
  model: RegistryModel | null;
  model_version: string | null;
  first_used_at: string;
  last_used_at: string;
  usage_count: number;
  endpoints: Array<{
    endpoint_host_id: string;
    kind: "hostname" | "ip_address";
    value: string;
    role: "source" | "local_service";
    port: number | null;
    first_seen: string;
    last_seen: string;
  }>;
  destinations: Array<{
    destination_host_id: string;
    kind: "hostname" | "ip_address";
    value: string;
    port: number | null;
    first_seen: string;
    last_seen: string;
  }>;
  users: Array<{
    endpoint_user_id: string;
    kind: "email" | "user_name" | "source_user_id";
    value: string;
    email: string | null;
    first_seen: string;
    last_seen: string;
  }>;
  connectors: Array<{
    connector_instance_id: string;
    name: string;
    connector_type: string;
    first_seen: string;
    last_seen: string;
  }>;
  workloads: Array<{
    namespace_name: string;
    workload_name: string;
    workload_kind: "deployment" | "stateful_set" | "daemon_set" | "job" | "cron_job" | "pod" | "service" | "node";
    runtime_image: string | null;
    first_seen: string;
    last_seen: string;
  }>;
  clients?: Array<{
    name: "langchain" | "langgraph" | "opencode" | "cursor" | "claude_code" | "codex" | "openai_python" | "openai_node" | "curl" | null;
    agent_id: string | null;
    connector_instance_id: string;
    first_seen: string;
    last_seen: string;
  }>;
  /** Full row counts; a findings page carries at most the first 25 rows of each list. */
  endpoints_total?: number;
  destinations_total?: number;
  users_total?: number;
  connectors_total?: number;
  workloads_total?: number;
  clients_total?: number;
}

export interface GovernanceFindingsResponse {
  unsanctioned: GovernanceFinding[];
  authorization_queue: GovernanceFinding[];
  sanctioned: GovernanceFinding[];
}

export interface ConnectorState {
  organization_parent_id?: string;
  sample?: boolean;
  connector_instance_id: string;
  connector_type: string;
  display_name: string;
  friendly_name: string | null;
  implementation_version: string;
  transport: string;
  health: "never_run" | "healthy" | "delayed" | "error" | "paused";
  cursor_value: string;
  last_success_at: string | null;
  last_poll_at: string | null;
  last_source_at: string | null;
  lag_seconds: number | null;
  polled_through?: string | null;
  backlog_seconds?: number | null;
  records_read_total: number;
  accepted_total: number;
  ignored_total: number;
  rejected_total: number;
  deduplicated_total: number;
  last_error_code: string | null;
  redaction_digest: string | null;
  descriptor: Record<string, unknown>;
}

export interface ConnectorJob {
  job_id: string;
  connector_instance_id: string;
  mode: string;
  status: "enabled" | "paused";
  schedule_seconds: number | null;
  next_run_at: string | null;
  leased: boolean;
  lease_until: string | null;
  source_reference_kind: string | null;
  source_reference: string | null;
  privacy: { credentials_sealed: boolean; plaintext_secret_stored: false; content_retained: false };
  attempt_count: number;
  consecutive_failures: number;
  last_started_at: string | null;
  last_finished_at: string | null;
  last_outcome: "completed" | "duplicate" | "failed" | "cancelled" | null;
  last_error_code: string | null;
  updated_at: string;
}

export interface SoftwareCoverage { connector_instance_id: string; devices: number; complete: number; access_denied: number; incomplete: number; not_collected: number; unsupported: number; stale: number; last_device_snapshot: string }
export interface LocalHostCollector { kind: string; scope: string | null; status: "complete" | "incomplete" | "access_denied" | "not_collected" | "unsupported" | string; examined: number }
/** What a scanned computer's latest scan could read. */
export interface LocalHostCoverage { connector_instance_id: string; os: string; collected_at: string; collectors: LocalHostCollector[] }
export interface ConnectorStatesResponse { items: ConnectorState[]; jobs: ConnectorJob[]; local_host_coverage?: LocalHostCoverage[]; software_coverage?: SoftwareCoverage[]; saas_inventory_coverage?: OAuthCoverage[]; saas_inventory_runs?: OAuthRun[]; oauth_coverage?: OAuthCoverage[]; oauth_runs?: OAuthRun[] }
export interface ConnectorConfigurationResponse { fields: Record<string, string>; credential_reentry_required: boolean }
export interface ConnectorSyncResponse { requested_at: string; job: ConnectorJob; content_retained: false }
export interface ConnectorSyncSweepResponse { requested_at: string; triggered: number; skipped_leased: number; skipped_paused: number; jobs: ConnectorJob[]; content_retained: false }
export interface ConnectorDeleteResponse { connector_instance_id: string; connector_type: string; display_name: string; friendly_name: string | null; job_id: string | null; schedule_deleted: boolean; runs_deleted: number; ingestion_batches_deleted: number; deleted_at: string }

export interface AuditResponse {
  items: Array<{ audit_id: string; at: string; actor: string; action: string; entity_type: string; entity_id: string; detail: Record<string, unknown> }>;
  /** Present while older events exist; pass it as `cursor` to fetch them. */
  next_cursor?: string;
}
export type AuditEvent = AuditResponse["items"][number];

export type ImportAdapter = "generic_saas_inventory" | "cloudflare_mcp" | "kong_mcp" | "mcpx" | "docker_mcp" | "openai_agents" | "claude_agents" | "gemini_agents" | "defender_stream" | "servicenow_agents" | "n8n_agents" | "nextdns" | "cloudflare_gateway" | "zscaler" | "palo_alto" | "route53_resolver" | "generic_dns" | "generic_proxy" | "aws_managed_ai" | "azure_openai" | "azure_ai_foundry" | "gcp_vertex_ai" | "aws_cloud_flow" | "aws_network_mapping" | "azure_cloud_flow" | "azure_network_mapping" | "gcp_cloud_flow" | "gcp_network_mapping" | "cloudflare_casb" | "kubernetes_api" | "litellm" | "cloudflare_ai_gateway";
export interface ImportPreviewResponse {
  saas_checkpoint?: SaasImportCheckpoint;
  descriptor: { connector_type: string; display_name: string; source_vendor: string; source_product: string; transport: string; required_permissions: string[]; requested_fields: string[]; prohibited_fields: string[]; privacy_contract: string };
  records_read: number;
  accepted: number;
  ignored: number;
  rejected: number;
  connector_instance_id: string;
  canonical_digest: string;
  observation_count: number;
  redaction: { pseudonymization: string; discarded_fields: string[]; source_bytes_retained: false };
  samples: Array<{ observed_at: string; kind: string; destination: string | null; actor: string | null; outcome: string | null }>;
  writes_data: false;
  source_bytes_retained: false;
  content_retained: false;
}
export interface ImportCommitResponse { saas_checkpoint?: SaasImportCheckpoint; run_id: string; batch_id: string; disposition: "accepted" | "retry" | "duplicate"; status: "completed" | "duplicate"; accepted: number; deduplicated: number; findings_updated: number; canonical_digest: string; content_retained: false }

export interface DataInventory { ai_logs: number; inventory_entities: number; findings: number; endpoint_hosts: number; destination_hosts: number; endpoint_users: number; connectors: number; connector_runs: number; ingestion_receipts: number; scanner_runs: number; audit_events: number; registry_sanctions: number }
export type TallyMutationResult<T> = { ok: true; data: T } | { ok: false; error: string };

export function connectorLabel(connector: Pick<ConnectorState, "display_name" | "friendly_name">) { return connector.friendly_name?.trim() || connector.display_name; }
export function getOverviewSummary(cookie?: string) { return getTallyJson<TallyOverviewSummary>("/overview", cookie); }
export function getRegistryProviders(cookie?: string) { return getTallyJson<RegistryProvider[]>("/registry/providers", cookie); }
export function getProviderDomains(cookie?: string) { return getTallyJson<Record<string, string[]>>("/registry/provider-domains", cookie); }
export function getRegistryModels(cookie?: string) { return getTallyJson<RegistryModel[]>("/registry/models", cookie); }
export function getGovernanceFindings(cookie?: string) { return getTallyJson<GovernanceFindingsResponse>("/findings", cookie); }
export function getTallyConnectors(cookie?: string) { return getTallyJson<ConnectorStatesResponse>("/connectors", cookie); }
export function getTallyAudit(cookie?: string, query = "") { return getTallyJson<AuditResponse>(`/audit${query}`, cookie); }
export function getDataInventory(cookie?: string) { return getTallyJson<DataInventory>("/data", cookie); }
export function getConnectorConfiguration(id: string) { return getTallyJson<ConnectorConfigurationResponse>(`/connectors/${encodeURIComponent(id)}/configuration`); }

export interface ConnectorRun {
  run_id: string;
  completed_at: string;
  status: string;
  records_read: number;
  accepted: number;
  rejected: number;
  error_code: string | null;
}

export function getConnectorRuns(id: string, before?: string) {
  const query = new URLSearchParams({ limit: "20" });
  if (before) query.set("before", before);
  return getTallyJson<{ items: ConnectorRun[]; next_cursor: string | null }>(
    `/connectors/${encodeURIComponent(id)}/runs?${query}`,
  );
}

export function setConnectorPaused(id: string, paused: boolean) {
  return mutateTallyJson<ConnectorJob>(`/connectors/${encodeURIComponent(id)}/schedule-state`, { paused });
}

export function scheduleConnector(payload: unknown): Promise<TallyMutationResult<ConnectorJob>> {
  return mutateTallyJson<ConnectorJob>("/connectors/schedules", payload);
}
export function syncConnector(id: string) { return mutateTally<ConnectorSyncResponse>(`/connectors/${encodeURIComponent(id)}/sync`, "POST"); }
export function syncAllConnectors() { return mutateTally<ConnectorSyncSweepResponse>("/connectors/sync", "POST"); }
export function deleteConnector(id: string) { return mutateTally<ConnectorDeleteResponse>(`/connectors/${encodeURIComponent(id)}`, "DELETE"); }
export function setRegistrySanction(kind: "provider" | "model", ids: string[], sanctioned: boolean | null) {
  return setRegistrySanctions(kind === "provider" ? ids : [], kind === "model" ? ids : [], sanctioned);
}
/** A provider's decision also covers the models it owns, so unsanctioning a lab leaves none of its models sanctioned. */
/** `null` returns them to the queue with no decision. */
export function setRegistrySanctions(providerIds: string[], modelIds: string[], sanctioned: boolean | null) {
  return mutateTallyJson<{ affected: number; models_included?: number }>("/registry/sanctions", { provider_ids: providerIds, model_ids: modelIds, sanctioned, include_models: providerIds.length > 0 });
}
export function deleteTallyData(request: { confirmation: string; scopes: string[]; before: string | null }) { return mutateTallyJson<DataInventory>("/data/delete", request); }

async function getTallyJson<T>(path: string, cookie?: string): Promise<T | null> {
  try {
    const response = await tallyFetch(path, { cache: "no-store", signal: AbortSignal.timeout(15_000), headers: cookie ? { cookie } : undefined });
    return response.ok ? (await response.json()) as T : null;
  } catch { return null; }
}

async function mutateTally<T>(path: string, method: "POST" | "DELETE"): Promise<TallyMutationResult<T>> {
  try {
    const response = await tallyFetch(path, { method, cache: "no-store" });
    if (!response.ok) return { ok: false, error: await problemMessage(response) };
    return { ok: true, data: (await response.json()) as T };
  } catch (error) { return { ok: false, error: error instanceof Error ? error.message : "Could not reach the Tally API." }; }
}

async function mutateTallyJson<T>(path: string, body: unknown): Promise<TallyMutationResult<T>> {
  try {
    const response = await tallyFetch(path, { method: "POST", cache: "no-store", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (!response.ok) return { ok: false, error: await problemMessage(response) };
    return { ok: true, data: (await response.json()) as T };
  } catch (error) { return { ok: false, error: error instanceof Error ? error.message : "Could not reach the Tally API." }; }
}

const problemMessages: Record<string, string> = {
  container: "Tally runs in a container here, so it cannot see your computer. Run `tally scan` on the computer instead.",
  unsupported_os: "Scanning this computer is not supported on its operating system yet.",
  local_host_scan_failed: "The scan could not finish on this computer. Run `tally scan` in a terminal to see why.",
  sample_connector_read_only: "Evaluation connectors are inactive and cannot connect to live sources. Add a separate connection for your environment.",
  sample_removal_in_progress: "Evaluation data removal is incomplete. Finish removing it before adding a new evaluation workspace.",
  connector_delete_blocked: "A connector is still enforcing a blocklist in its vendor account, so nothing was deleted. Turn off enforcement for that connector, wait for its rules to be removed, and try again.",
};

async function problemMessage(response: Response) {
  const body = (await response.text()).trim();
  try {
    const problem = JSON.parse(body) as { code?: string; title?: string; detail?: string; error?: unknown };
    if (problem.code === "connector_schedule_invalid" && typeof problem.detail === "string" && problem.detail) {
      return problem.detail;
    }
    const known = problem.code ? problemMessages[problem.code] : undefined;
    if (known) return known;
    if (problem.title) return problem.title.replaceAll("_", " ");
    // tallyd's own checks (the request origin, for example) answer {"error": "..."}.
    if (typeof problem.error === "string" && problem.error) return problem.error.slice(0, 300);
  } catch { /* use safe response text */ }
  return body.length ? body.slice(0, 300) : `Tally rejected this request (${response.status}).`;
}

let deniedAt = 0;

/** Whether a Tally request refused this user's role (403) since `time`, so a page can say the
 * view needs another role instead of reporting a connection problem. */
export function accessDeniedSince(time: number) { return deniedAt >= time; }

/** Fetches a Tally path and forwards a host application's bearer token when one is present. */
export async function tallyFetch(path: string, init: RequestInit = {}) {
  const token = typeof window !== "undefined" ? hostBearerToken() : null;
  const headers = new Headers(init.headers);
  if (token && !headers.has("authorization")) headers.set("authorization", `Bearer ${token}`);
  const response = await fetch(`${tallyApiBase()}${path}`, { ...init, headers });
  if (typeof window !== "undefined") {
    if (response.status === 403) deniedAt = Date.now();
    // The standalone session ended while the console was open. A host application that
    // supplies its own bearer token handles expiry itself.
    if (response.status === 401 && !hostSuppliesBearerToken()) returnToSignIn();
  }
  return response;
}

function tallyApiBase() {
  if (typeof window !== "undefined") return "/api/v1/tally";
  return process.env.TALLY_API_INTERNAL_URL || "http://127.0.0.1:8788/api/v1/tally";
}

export interface SampleDataStatus {
  present: boolean; state: "absent" | "adding" | "ready" | "partial" | "removing";
  created_at: string | null; counts: DataInventory; connector_types: string[]; categories: string[]; observation_kinds: string[];
}
export interface LocalHostSelfScanStatus { available: boolean; reason?: string; os?: string }
export interface LocalHostScanResult { source_id: string; run_id: string; status: string; accepted: number; browser_products: number; records: number; gaps?: LocalHostCollector[] }
export function getLocalHostSelfScan() { return getTallyJson<LocalHostSelfScanStatus>("/local-host/self-scan"); }
export function runLocalHostSelfScan() { return mutateTallyJson<LocalHostScanResult>("/local-host/self-scan", {}); }
/** A computer whose `tally scan` is watching with its own credential. */
export interface LocalHostCredential { source_id: string; created_by: string; created_at: string; last_used_at: string | null }
/** Watching computers this user may stop; empty when the host has no standalone accounts. */
export async function getLocalHostCredentials(): Promise<LocalHostCredential[]> {
  try {
    const response = await authFetch("local-host/credentials", { cache: "no-store", signal: AbortSignal.timeout(10_000) });
    return response.ok ? (await response.json()) as LocalHostCredential[] : [];
  } catch { return []; }
}
/** Keeps watching a computer that was just scanned. For the server's own computer this is the
 * whole switch; the credential's token is not needed and is discarded here. */
export async function startLocalHostWatching(sourceId: string): Promise<boolean> {
  try {
    const response = await authFetch("local-host/credentials", { method: "POST", cache: "no-store", headers: { "content-type": "application/json" }, body: JSON.stringify({ source_id: sourceId }) });
    return response.ok;
  } catch { return false; }
}
/** Stops a computer's watcher at its next check. Its findings stay until deleted. */
export async function stopLocalHostScanning(sourceId: string): Promise<TallyMutationResult<null>> {
  try {
    const response = await authFetch(`local-host/credentials/${encodeURIComponent(sourceId)}`, { method: "DELETE", cache: "no-store" });
    return response.ok ? { ok: true, data: null } : { ok: false, error: await problemMessage(response) };
  } catch { return { ok: false, error: "Could not reach Tally." }; }
}
/** A watcher checks in every minute by default; three missed checks means it is not live. */
export const LOCAL_HOST_LIVE_MS = 3 * 60_000;
export const LOCAL_HOST_CONNECTOR_TYPE = "local_host_v1";

export function getSampleData() { return getTallyJson<SampleDataStatus>("/data/sample"); }
export function addSampleData() { return mutateTallyJson<SampleDataStatus>("/data/sample", {}); }
export function removeSampleData() { return mutateTallyJson<SampleDataStatus>("/data/sample/delete", { confirmation: "delete evaluation data" }); }
export function previewTallyData(request: { scopes: string[]; before: string | null }) { return mutateTallyJson<DataInventory>("/data/preview", request); }

export interface OAuthRun { connector_instance_id: string; run_id: string; provider: string; status: string; started_at: string; updated_at: string; pages: number; scopes: number; complete_scopes: number; failed_scopes: number; examined: number; matched: number }
export interface OAuthCoverage { collecting: number; pages: number; connector_instance_id: string; dataset: string; scopes: number; complete: number; access_denied: number; incomplete: number; not_collected: number; unsupported: number; stale: number; examined: number; matched: number; last_attempt: string; last_complete: string | null }

export interface SaasImportCheckpoint {run_id:string; next_sequence:number; previous_digest:string; status:string; scopes:Array<{dataset:string; scope_kind:string; scope_id:string; next_page:number; previous_digest:string; final_page:boolean}>}
