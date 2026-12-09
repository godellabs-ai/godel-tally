import type { EstateRecord } from "./estate";

/** Backend-grouped AI inventory. Wording, grouping, totals and identity come from the server. */
export interface Labelled { value: string; label: string }
/** `display` is the short name shown on cards and lists; `full` is the longer name behind it, when there is one. */
export interface InventoryLocation { id: string | null; kind: string; label: string; display: string; full?: string | null; note?: string | null; hostname_keyed: boolean }
export interface InventoryAssociation { role: string; role_label: string; label: string | null; status: string; source: string | null; basis: string; valid_until: string | null; observation_id: string | null }
export interface InventoryIdentity {
  summary: { kind: "single" | "multiple" | "ambiguous" | "unknown" | "expired"; label: string; detail: string };
  /** A preview; `total` counts every association and `/identities` pages the reported ones. */
  associations: InventoryAssociation[]; total?: number; roles?: Array<{ role: string; /** Pluralised when count > 1. */ role_label: string; count: number }>;
  truncated: boolean; expired_evidence: number; request_actor_inferred: false;
  device: { device_id: string | null; hostname: string | null; status: string; reason: string } | null;
}
export interface InventoryItem {
  key: string; name: string; ai_kind: string; ai_ids: string[]; product: string | null;
  /** The surface it is shown under (coding agents, models, browsers, framework agents, AI apps); `surface` is the finer kind of record. */
  category: Labelled; surface: Labelled; location: InventoryLocation | null;
  state: Labelled & { summary: string; activity: boolean }; states: Labelled[];
  lifecycle: Labelled & { source_state: string | null };
  evidence_sentence: string | null; outcome: string | null;
  sources: Array<{ connector_id: string; connector_type: string; name: string; states: string[] }>;
  evidence_count: number; related_count: number; identity: InventoryIdentity;
  review: { sanctioned: boolean | null; flagged: boolean; decidable: boolean; status: ReviewStatus; /** Tally's built-in decision, or one a person made. */ source?: "default" | "you" | null };
  first_seen: number; last_seen: number; last_activity: number;
}
export interface InventoryScope { window_days: number; since: number; activity: string; inventory: string }
export interface InventoryFacet extends Labelled { count: number }
export interface InventoryPage {
  as_of: number; total: number; items: InventoryItem[]; next_cursor: string | null;
  facets: { category: InventoryFacet[]; surface: InventoryFacet[]; evidence: InventoryFacet[]; review: InventoryFacet[] }; scope: InventoryScope; scan_limited: boolean; limits: string[];
}
export interface InventoryEvidence {
  state: Labelled; in_scope: boolean; count?: number; sentence: string; source: string; connector_id: string; connector_type: string; relationship: string;
  observation_id: string; record_id: string; related: { id: string; kind: string; name: string } | null;
  first_seen: number; last_seen: number; outcome: string | null; mcp_evidence: string | null;
}
export interface InventoryDetail {
  as_of: number; item: InventoryItem; evidence: InventoryEvidence[]; evidence_total?: number; meaning?: string | null; records: EstateRecord[]; records_total?: number;
  related_items: Array<{ key: string; name: string; surface: string; state: string; state_value: string; same_product: boolean }>;
  creator: { reported: false; label: string } | { reported: true; associations: InventoryAssociation[] };
  timeline: { first_observed: number; last_observed: number; last_activity_in_scope: number; notes: string[] };
  scope: InventoryScope;
}
export interface InventoryGraphNode {
  id: string; kind: "estate" | "category" | "location" | "item"; label: string; count?: number; more?: number;
  /** Surface: coding, mcp, models, browser, framework or apps. Items also carry their finer `surface`. */
  category?: string; surface?: string; location_kind?: string;
  /** Location nodes: the longer name behind `label`, the raw text to search for, and a caution about what it identifies. */
  full?: string | null; search?: string | null; note?: string | null; key?: string; ai_kind?: string; state?: Labelled; sanctioned?: boolean | null;
  /** Item nodes: this item's decision. Other nodes: decision counts underneath. */
  decision?: ReviewStatus; review?: Partial<Record<ReviewStatus, number>>;
  children: InventoryGraphNode[];
}
export interface InventoryGraph { as_of: number; total: number; scan_limited: boolean; scope: InventoryScope; root: InventoryGraphNode }

/** `authorization_queue` is AI that takes a sanction decision and has none; `not_applicable` is neutral inventory. */
export type ReviewStatus = "sanctioned" | "unsanctioned" | "authorization_queue" | "not_applicable";
export type InventoryReview = "" | "sanctioned" | "unsanctioned" | "authorization_queue" | "unreviewed" | "flagged";
export interface InventoryFilters { q: string; category: string[]; surface: string[]; evidence: string[]; review: InventoryReview; window: number }
export type OverviewView = "map" | "list" | "events";
export const windowOptions = [7, 30, 90] as const;
export const defaultFilters: InventoryFilters = { q: "", category: [], surface: [], evidence: [], review: "", window: 30 };
const reviews: InventoryReview[] = ["sanctioned", "unsanctioned", "authorization_queue", "unreviewed", "flagged"];
const list = (value: string | null) => (value ?? "").split(",").map(item => item.trim()).filter(Boolean).slice(0, 16);

/**
 * Reads overview state from the URL. The map is the default view. Earlier links stay valid:
 * `view=sanctioned|unsanctioned|authorization` filter the inventory by decision, and `#findings`
 * opens the event stream (with that authorization status when one is given).
 */
export function readOverviewParams(params: URLSearchParams, hash = "") {
  const legacy = params.get("view");
  const days = Number(params.get("window"));
  const layout = params.get("layout");
  const events = hash === "#findings" || layout === "events";
  const decision = legacy === "authorization" || legacy === "authorization_queue" ? "authorization_queue" : legacy === "sanctioned" || legacy === "unsanctioned" ? legacy : "";
  // In the event stream the legacy value is its authorization status, not an inventory filter.
  const review = (params.get("review") ?? (events ? "" : decision)) as InventoryReview;
  const filters: InventoryFilters = {
    q: (params.get("q") ?? "").slice(0, 256), category: list(params.get("category")), surface: list(params.get("surface")), evidence: list(params.get("evidence")),
    review: reviews.includes(review) ? review : "", window: windowOptions.includes(days as typeof windowOptions[number]) ? days : 30,
  };
  const status = legacy === "authorization" || legacy === "authorization_queue" ? "authorization_queue" : legacy === "sanctioned" || legacy === "unsanctioned" ? legacy : "all";
  const view: OverviewView = events ? "events" : layout === "list" ? "list" : "map";
  return { filters, view, status: status as "all" | "authorization_queue" | "sanctioned" | "unsanctioned", item: params.get("item") };
}

/** The canonical overview URL for a state; defaults are omitted so links stay short. */
export function overviewSearch(filters: InventoryFilters, view: OverviewView, item?: string | null) {
  const params = new URLSearchParams();
  if (filters.q) params.set("q", filters.q);
  if (filters.category.length) params.set("category", filters.category.join(","));
  if (filters.surface.length) params.set("surface", filters.surface.join(","));
  if (filters.evidence.length) params.set("evidence", filters.evidence.join(","));
  if (filters.review) params.set("review", filters.review);
  if (filters.window !== 30) params.set("window", String(filters.window));
  // The event stream is addressed by `#findings`, as earlier links were.
  if (view === "list") params.set("layout", view);
  if (item) params.set("item", item);
  const value = params.toString();
  return value ? `?${value}` : "";
}

/** API query for the inventory endpoints. */
export function inventoryQuery(filters: InventoryFilters, extra: Record<string, string | undefined> = {}) {
  const params = new URLSearchParams({ window_days: String(filters.window) });
  if (filters.q.trim()) params.set("q", filters.q.trim());
  if (filters.category.length) params.set("category", filters.category.join(","));
  if (filters.surface.length) params.set("surface", filters.surface.join(","));
  if (filters.evidence.length) params.set("evidence", filters.evidence.join(","));
  if (filters.review) params.set("review", filters.review);
  for (const [key, value] of Object.entries(extra)) if (value) params.set(key, value);
  return params.toString();
}

export function activeFilterCount(filters: InventoryFilters) {
  return (filters.q ? 1 : 0) + filters.category.length + filters.surface.length + filters.evidence.length + (filters.review ? 1 : 0) + (filters.window !== 30 ? 1 : 0);
}

/** Items no decision applies to (neutral inventory): All minus the three decision chips. */
export function inventoryOnlyCount(reviewCounts?: InventoryFacet[]): number {
  const count = (value: string) => reviewCounts?.find((facet) => facet.value === value)?.count ?? 0;
  const decided = count("sanctioned") + count("unsanctioned") + count("authorization_queue");
  return Math.max(0, count("") - decided);
}
export const reviewLabels: Record<Exclude<InventoryReview, "">, string> = { sanctioned: "Sanctioned", unsanctioned: "Unsanctioned", authorization_queue: "Authorization queue", unreviewed: "No decision", flagged: "Flagged" };
/** Unknown review status is not unsanctioned. Neutral inventory has no decision at all. */
export function reviewLabel(review: Pick<InventoryItem["review"], "sanctioned"> & { status?: ReviewStatus }) {
  const status = review.status ?? (review.sanctioned === true ? "sanctioned" : review.sanctioned === false ? "unsanctioned" : "not_applicable");
  return { sanctioned: "Sanctioned", unsanctioned: "Unsanctioned", authorization_queue: "Awaiting decision", not_applicable: "No decision applies" }[status];
}

export function relativeTime(time: number, now = Date.now()) {
  const minutes = Math.max(0, Math.floor((now - time) / 60000));
  return minutes < 1 ? "just now" : minutes < 60 ? `${minutes}m ago` : minutes < 1440 ? `${Math.floor(minutes / 60)}h ago` : `${Math.floor(minutes / 1440)}d ago`;
}

export interface InventoryIdentityPage { total: number; items: Array<{ label: string; role: string; role_label: string; evidence: string }>; next_offset: number | null }
