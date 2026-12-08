import type { InventoryAssociation, InventoryDetail, InventoryGraph, InventoryGraphNode, InventoryItem, InventoryPage } from "../../lib/ai-inventory";

const now = Date.parse("2026-10-29T08:00:00Z");
const hour = 3_600_000;
const scope = { window_days: 30, since: now - 30 * 24 * hour, activity: "Activity evidence from the last 30 days", inventory: "Installed, configured, seat and access evidence uses current source membership; no-longer-reported items are labelled, not hidden." };
const activity = new Set(["request_observed", "network_contact", "dns_lookup", "activity_reported", "process_start"]);
const states: Record<string, string> = { request_observed: "Request observed", network_contact: "Network contact", dns_lookup: "DNS lookup", process_start: "Process start reported", configured: "Configured", installed: "Installed", seat_assigned: "Seat assigned", access_granted: "Access granted" };
const surfaces: Record<string, string> = { device_app: "Device apps", agent: "Local agents", network: "Network / browser", saas_app: "SaaS apps", oauth_app: "OAuth apps", managed_agent: "Managed agents", cloud_resource: "Cloud AI", mcp: "MCP" };

const categories: Record<string, string> = { coding: "Coding agents", mcp: "MCP servers", models: "Models", browser: "Browsers", framework: "Framework agents", apps: "AI apps" };
/** Mirrors the server: the surface an item is shown under, from its kind of record. */
function categoryOf(surface: string, aiKind: string) {
  if (surface === "mcp") return "mcp";
  if (surface === "agent") return "coding";
  if (surface === "local_model") return "models";
  if (surface === "network") return ["endpoint", "model"].includes(aiKind) ? "models" : "browser";
  return ["managed_agent", "cloud_resource"].includes(surface) ? "framework" : "apps";
}

function association(label: string | null, role: string, role_label: string, source: string, basis: string, status = "observed"): InventoryAssociation {
  return { label, role, role_label, status, source, basis, valid_until: null, observation_id: null };
}

/** The server's review: only decidable items carry a decision or sit in the authorization queue. */
export function review(sanctioned: boolean | null, decidable: boolean, flagged = false): InventoryItem["review"] {
  return { sanctioned, flagged, decidable, status: sanctioned === true ? "sanctioned" : sanctioned === false ? "unsanctioned" : decidable ? "authorization_queue" : "not_applicable" };
}

function item(key: string, name: string, surface: string, location: [string, string] | null, state: string, summary: string, identity: InventoryItem["identity"]["summary"], extra: Partial<InventoryItem> = {}): InventoryItem {
  return {
    key, name, ai_kind: "agent", ai_ids: [`record-${key}`], product: null,
    category: { value: categoryOf(surface, extra.ai_kind ?? "agent"), label: categories[categoryOf(surface, extra.ai_kind ?? "agent")] },
    surface: { value: surface, label: surfaces[surface] },
    location: location ? { id: `location-${location[1]}`, kind: location[0], label: location[1], display: location[0] === "source_address" ? `Unidentified source · ${location[1]}` : location[1], note: location[0] === "source_address" ? "A network address can be a proxy or NAT; it does not identify one device." : null, hostname_keyed: location[0] === "device" } : null,
    state: { value: state, label: states[state], summary, activity: activity.has(state) }, states: [{ value: state, label: states[state] }],
    lifecycle: { value: "current", label: "Currently reported", source_state: null },
    evidence_sentence: null, outcome: null, sources: [{ connector_id: `source-${key}`, connector_type: "fixture", name: "Fixture source", states: [state] }],
    evidence_count: 1, related_count: 0,
    identity: { summary: identity, associations: [], truncated: false, expired_evidence: 0, request_actor_inferred: false, device: null },
    review: review(null, false), first_seen: now - 72 * hour, last_seen: now - hour, last_activity: now - hour, ...extra,
  };
}

const unknown = { kind: "unknown" as const, label: "Not reported", detail: "No source reports an associated identity." };

/** Illustrative synthetic rows; values come from the server in production. */
export function inventoryItems(): InventoryItem[] {
  const items = [
    item("claude-mbp017", "Claude", "device_app", ["device", "MBP-017"], "installed", "Installed; execution unknown", { kind: "single", label: "Bob", detail: "Assigned device owner, not a proven user · Intune" }, { ai_kind: "software", sources: [{ connector_id: "jamf", connector_type: "jamf_platform", name: "Jamf", states: ["installed"] }] }),
    item("openai-lap042", "OpenAI API", "network", ["device", "LAP-042"], "network_contact", "Network contact; destination contact, not necessarily an AI request", { kind: "single", label: "alice@example.test", detail: "User reported with this evidence · Zscaler" }, { ai_kind: "provider", review: review(null, true), outcome: "Blocked", last_activity: now - 2 * hour, sources: [{ connector_id: "zscaler", connector_type: "zscaler", name: "Zscaler", states: ["network_contact"] }, { connector_id: "palo", connector_type: "palo_alto", name: "Palo Alto", states: ["network_contact"] }] }),
    item("cursor-lap099", "Cursor", "agent", ["device", "LAP-099"], "process_start", "Process start reported; current liveness unknown", { kind: "single", label: "casey", detail: "Reported process account · Defender" }, { last_activity: now - 3 * hour }),
    item("support-agentcore", "Support agent", "managed_agent", ["tenant", "AWS AgentCore · account 1234 us-east-1"], "configured", "Configured; execution not established", unknown, { last_activity: now - 4 * hour }),
    item("teams-app", "Helpdesk AI", "saas_app", ["tenant", "Microsoft Teams · group team-1"], "installed", "Installed; execution unknown", { kind: "single", label: "Finance team", detail: "Associated group, not a proven user · Teams installations" }, { last_activity: now - 5 * hour }),
    item("gemini-workspace", "Gemini", "oauth_app", ["tenant", "Google Workspace · tenant corp"], "access_granted", "Access granted; device and use not established", { kind: "single", label: "dana@example.test", detail: "Grant subject, not a proven user · Workspace OAuth" }, { last_activity: now - 6 * hour }),
    item("dns-address", "OpenAI API", "network", ["source_address", "10.1.2.3"], "dns_lookup", "DNS lookup; a lookup only; no connection or request established", { kind: "unknown", label: "Not reported", detail: "The source did not report a user for this contact." }, { ai_kind: "provider", last_activity: now - 7 * hour }),
    item("context7", "Context7", "mcp", ["device", "LAP-042"], "configured", "Configured; execution not established", unknown, { ai_kind: "mcp_server", review: review(false, true), last_activity: now - 8 * hour }),
    item("shared-ws", "ChatGPT", "device_app", ["device", "SHARED-WS-1"], "installed", "Installed; execution unknown", { kind: "multiple", label: "2 associated identities", detail: "Same role: last logged-in user" }, { ai_kind: "software", last_activity: now - 9 * hour }),
    item("claude-mbp018", "Claude", "device_app", ["device", "MBP-018"], "installed", "No longer reported; last reported installed", unknown, { ai_kind: "software", lifecycle: { value: "no_longer_reported", label: "No longer reported", source_state: "no_longer_reported" }, last_activity: now - 30 * hour }),
  ];
  items[0].identity.associations = [association("Bob", "assigned_owner", "assigned device owner", "Intune", "Bob is associated with MBP-017 as its assigned device owner according to Intune.", "correlated")];
  items[1].identity.associations = [association("alice@example.test", "source_reported_user", "user reported with this evidence", "Zscaler", "Zscaler reported this identity with the evidence.")];
  return items;
}

/** Filler rows for pagination; each is a distinct device. */
export function fillerItems(count: number): InventoryItem[] {
  return Array.from({ length: count }, (_, index) => item(`filler-${index}`, `Copilot ${index}`, "device_app", ["device", `DEV-${String(index).padStart(3, "0")}`], "installed", "Installed; execution unknown", unknown, { last_activity: now - (40 + index) * hour }));
}

export function inventoryPage(params: URLSearchParams, items = inventoryItems()): InventoryPage {
  const q = (params.get("q") ?? "").toLowerCase();
  const list = (name: string) => (params.get(name) ?? "").split(",").filter(Boolean);
  const decision = params.get("review");
  const admits = (row: InventoryItem, skip?: string) => (!q || [row.name, row.location?.display, row.identity.summary.label, ...row.sources.map(source => source.name)].some(value => value?.toLowerCase().includes(q)))
    && (skip === "category" || !list("category").length || list("category").includes(row.category.value))
    && (skip === "surface" || !list("surface").length || list("surface").includes(row.surface.value))
    && (skip === "evidence" || !list("evidence").length || list("evidence").includes(row.state.value))
    && (skip === "review" || !decision || (decision === "unreviewed" ? row.review.sanctioned === null : decision === "flagged" ? row.review.flagged : row.review.status === decision));
  const matching = items.filter(row => admits(row)).sort((a, b) => b.last_activity - a.last_activity || a.key.localeCompare(b.key));
  const limit = Number(params.get("limit") ?? 50);
  const start = Number(params.get("cursor") ?? 0);
  const count = (facet: string, value: (row: InventoryItem) => string) => (labels: Record<string, string>) => Object.entries(labels).map(([key, label]) => ({ value: key, label, count: items.filter(row => admits(row, facet) && value(row) === key).length }));
  return {
    as_of: now, total: matching.length, items: matching.slice(start, start + limit), next_cursor: start + limit < matching.length ? String(start + limit) : null,
    facets: { category: count("category", row => row.category.value)(categories), surface: count("surface", row => row.surface.value)(surfaces), evidence: count("evidence", row => row.state.value)(states), review: [
      { value: "", label: "All AI", count: items.filter(row => admits(row, "review")).length },
      ...count("review", row => row.review.status)({ sanctioned: "Sanctioned", unsanctioned: "Unsanctioned", authorization_queue: "Authorization queue" }),
      { value: "flagged", label: "Flagged", count: items.filter(row => admits(row, "review") && row.review.flagged).length },
    ] },
    scope, scan_limited: false, limits: ["Search covers AI names, locations, providers, related destinations, sources and identities reported with the evidence."],
  };
}

export function inventoryDetail(key: string, items = inventoryItems()): InventoryDetail | null {
  const row = items.find(candidate => candidate.key === key);
  if (!row) return null;
  const source = row.sources[0];
  return {
    as_of: now, item: row, scope,
    evidence: row.sources.map(source => ({ state: { value: row.state.value, label: row.state.label }, in_scope: true, sentence: `${source.name} ${row.state.activity ? "reported" : "reports"} ${row.state.label.toLowerCase()} ${row.state.activity ? "from" : "on"} ${row.location?.display ?? "an unreported location"}${row.outcome ? `; latest reported action: ${row.outcome}` : ""}. ${row.state.summary.split("; ").slice(1).join("; ")}.`, source: source.name, connector_id: source.connector_id, connector_type: source.connector_type, relationship: "", observation_id: `${row.key}-event`, record_id: row.ai_ids[0], related: null, first_seen: row.first_seen, last_seen: row.last_seen, outcome: row.outcome, mcp_evidence: null })),
    records: [{ id: row.ai_ids[0], record_type: "node", first_seen: row.first_seen, last_seen: row.last_seen, sanctioned: row.review.sanctioned, flagged: row.review.flagged, registry_id: row.ai_kind === "provider" ? "provider-openai" : null,
      detail: { kind: row.ai_kind, name: row.name, source: null, target: null, platform: null, state: null, confidence: "source_reported", basis: "Source metadata", connector_id: source.connector_id, connector_type: source.connector_type, observation_id: `${row.key}-event`, registry_entry_id: null, hostname: null, source_ip: null, model: null, process_id: null, parent_process_id: null, region: null, identity_kind: null, config_file: null } }],
    related_items: [], creator: { reported: false, label: "Not reported" },
    timeline: { first_observed: row.first_seen, last_observed: row.last_seen, last_activity_in_scope: row.last_activity, notes: ["First observed is the earliest retained evidence, not the creation time.", "Inventory refresh times are not usage times."] },
  };
}

const decisions = (rows: InventoryItem[]) => rows.reduce<Record<string, number>>((counts, row) => ({ ...counts, [row.review.status]: (counts[row.review.status] ?? 0) + 1 }), {});

/** Mirrors the server: a word for the kind of place, then its name, for the map\'s Location column. */
function mapLabel(kind: string | undefined, raw: string | undefined, fallback: string) {
  if (!kind || !raw) return fallback;
  if (kind === "device") return /^[\d.:]+$/.test(raw) ? `Network · ${raw}` : `Device · ${raw}`;
  if (kind === "source_address") return `Network · ${raw}`;
  if (kind === "tenant") return `Cloud · ${raw.replace(/\btenant\b\s*/i, "")}`;
  return fallback;
}

export function inventoryGraph(params: URLSearchParams, items = inventoryItems()): InventoryGraph {
  const rows = inventoryPage(new URLSearchParams({ ...Object.fromEntries(params), limit: "1000" }), items).items;
  const group = <T,>(list: InventoryItem[], key: (row: InventoryItem) => string, make: (id: string, rows: InventoryItem[]) => T) => {
    const map = new Map<string, InventoryItem[]>();
    for (const row of list) map.set(key(row), [...(map.get(key(row)) ?? []), row]);
    return [...map].map(([id, rows]) => make(id, rows));
  };
  const children: InventoryGraphNode[] = group<InventoryGraphNode>(rows, row => row.category.value, (category, inCategory) => ({
    id: `category:${category}`, kind: "category", category, label: categories[category], count: inCategory.length, review: decisions(inCategory), more: 0,
    children: group<InventoryGraphNode>(inCategory, row => row.location?.display ?? "Location not reported", (label, items) => ({
      id: `location:${category}:${label}`, kind: "location", category, location_kind: items[0].location?.kind ?? "none", label: mapLabel(items[0].location?.kind, items[0].location?.label, label), search: items[0].location?.label ?? null, note: items[0].location?.note ?? null,
      count: items.length, review: decisions(items), more: 0,
      children: items.map(row => ({ id: `item:${row.key}`, kind: "item", key: row.key, label: row.name, category, surface: row.surface.value, state: { value: row.state.value, label: row.state.label }, sanctioned: row.review.sanctioned, decision: row.review.status, children: [] })),
    })),
  }));
  return { as_of: now, total: rows.length, scan_limited: false, scope, root: { id: "estate", kind: "estate", label: "AI estate", count: rows.length, review: decisions(rows), more: 0, children } };
}
