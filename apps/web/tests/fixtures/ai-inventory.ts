import type { InventoryAssociation, InventoryDetail, InventoryGraph, InventoryGraphNode, InventoryItem, InventoryPage } from "../../lib/ai-inventory";

const now = Date.parse("2026-10-29T08:00:00Z");
const hour = 3_600_000;
const scope = { window_days: 30, since: now - 30 * 24 * hour, activity: "Activity evidence from the last 30 days", inventory: "Installed, configured, seat and access evidence uses current source membership; no-longer-reported items are labelled, not hidden." };
const activity = new Set(["request_observed", "network_contact", "dns_lookup", "activity_reported", "process_start"]);
const states: Record<string, string> = { request_observed: "Request observed", network_contact: "Network contact", dns_lookup: "DNS lookup", process_start: "Process start reported", configured: "Configured", installed: "Installed", seat_assigned: "Seat assigned", access_granted: "Access granted" };
const surfaces: Record<string, string> = { device_app: "Device apps", agent: "Local agents", network: "Network / browser", saas_app: "SaaS apps", oauth_app: "OAuth apps", managed_agent: "Managed agents", cloud_resource: "Cloud AI", mcp: "MCP" };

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
    surface: { value: surface, label: surfaces[surface] },
    location: location ? { id: `location-${location[1]}`, kind: location[0], label: location[1], display: location[0] === "source_address" ? `${location[1]} (source address, not a unique device)` : location[1], hostname_keyed: location[0] === "device" } : null,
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
    && (skip === "surface" || !list("surface").length || list("surface").includes(row.surface.value))
    && (skip === "evidence" || !list("evidence").length || list("evidence").includes(row.state.value))
    && (skip === "review" || !decision || (decision === "unreviewed" ? row.review.sanctioned === null : decision === "flagged" ? row.review.flagged : row.review.status === decision));
  const matching = items.filter(row => admits(row)).sort((a, b) => b.last_activity - a.last_activity || a.key.localeCompare(b.key));
  const limit = Number(params.get("limit") ?? 50);
  const start = Number(params.get("cursor") ?? 0);
  const count = (facet: string, value: (row: InventoryItem) => string) => (labels: Record<string, string>) => Object.entries(labels).map(([key, label]) => ({ value: key, label, count: items.filter(row => admits(row, facet) && value(row) === key).length }));
  return {
    as_of: now, total: matching.length, items: matching.slice(start, start + limit), next_cursor: start + limit < matching.length ? String(start + limit) : null,
    facets: { surface: count("surface", row => row.surface.value)(surfaces), evidence: count("evidence", row => row.state.value)(states), review: [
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

export function inventoryGraph(params: URLSearchParams, items = inventoryItems()): InventoryGraph {
  const rows = inventoryPage(new URLSearchParams({ ...Object.fromEntries(params), limit: "1000" }), items).items;
  const bySurface = new Map<string, InventoryItem[]>();
  for (const row of rows) bySurface.set(row.surface.value, [...(bySurface.get(row.surface.value) ?? []), row]);
  const children: InventoryGraphNode[] = [...bySurface].map(([surface, list]) => {
    const locations = new Map<string, InventoryItem[]>();
    for (const row of list) locations.set(row.location?.display ?? "Location not reported", [...(locations.get(row.location?.display ?? "Location not reported") ?? []), row]);
    return { id: `surface:${surface}`, kind: "surface", surface, label: surfaces[surface], count: list.length, review: decisions(list), more: 0, children: [...locations].map(([label, items]) => ({ id: `location:${surface}:${label}`, kind: "location", location_kind: items[0].location?.kind ?? "none", label, count: items.length, review: decisions(items), more: 0, children: items.map(row => ({ id: `item:${row.key}`, kind: "item", key: row.key, label: row.name, surface, state: { value: row.state.value, label: row.state.label }, sanctioned: row.review.sanctioned, decision: row.review.status, children: [] })) })) };
  });
  return { as_of: now, total: rows.length, scan_limited: false, scope, root: { id: "estate", kind: "estate", label: "AI estate", count: rows.length, review: decisions(rows), more: 0, children } };
}
