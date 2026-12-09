"use client";
import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { createPortal } from "react-dom";
import { usePathname, useSearchParams } from "next/navigation";
import Link from "next/link";
import { List, Network, Radar, ScrollText } from "lucide-react";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { defaultFilters, activeFilterCount, inventoryQuery, windowOptions, overviewSearch, readOverviewParams, type InventoryFilters, type InventoryItem, type InventoryPage, type InventoryGraphNode, type OverviewView } from "../../lib/ai-inventory";
import type { EventAuthorizationStatus } from "../../lib/event-stream";
import { useCurrentUser } from "../../lib/current-user";
import { LocalHostScan } from "../local-host-scan";
import { ScanGapsNotice } from "../local-host-gaps";
import { EventStream } from "../event-stream";
import { SampleData } from "../sample-data";
import { OverviewDataStatus } from "./overview-data-status";
import { InventoryToolbar } from "../ai-inventory/inventory-toolbar";
import { InventoryList } from "../ai-inventory/inventory-list";
import { InventoryDrawer } from "../ai-inventory/inventory-drawer";
import { InventoryMap } from "../ai-inventory/inventory-map";
import { useInventoryGraph, useInventoryItem, useInventoryPage } from "../ai-inventory/use-ai-inventory";
import { ExportMenu, type ExportRange, type ExportRows } from "../export-buttons";
import { describeFilters, MAX_EXPORT_ROWS } from "../../lib/export";
import { tallyFetch } from "../../lib/tally";

const views: Array<{ value: OverviewView; label: string; icon: typeof List }> = [
  { value: "map", label: "Map", icon: Network },
  { value: "list", label: "List", icon: List },
  { value: "events", label: "Events", icon: ScrollText },
];
/** The one empty panel for Map, List and Events when no AI has been found. */
function OverviewEmpty() {
  return <section aria-label="AI inventory" className="grid min-h-[22rem] flex-1 place-items-center rounded-xl border border-border bg-card">
    <EmptyState variant="inline" icon={Radar} title="No AI found yet"
      description="Scan this computer above, or connect a source. This reflects what sources report, not proof that no AI is present."
      action={<Button asChild size="sm" variant="outline"><Link href="/connectors">Manage sources</Link></Button>} />
  </section>;
}
const subscribeNothing = () => () => {};
const subscribeWide = (notify: () => void) => { const query = window.matchMedia("(min-width: 768px)"); query.addEventListener("change", notify); return () => query.removeEventListener("change", notify); };
const inventoryColumns = ["name", "kind", "category", "surface", "location", "state", "decision", "flagged", "sources", "evidence_count", "first_seen", "last_seen", "last_activity", "key"];
const exportRanges: ExportRange[] = windowOptions.map(days => ({ value: String(days), label: `${days} days`, days }));
const isoTime = (millis: number) => millis ? new Date(millis).toISOString() : "";
const decisionLabel = (status: string) => ({ sanctioned: "Sanctioned", unsanctioned: "Unsanctioned", authorization_queue: "Needs decision", not_applicable: "Not applicable" } as Record<string, string>)[status] ?? status;

/** One flat line per AI item, the fields the list shows, in plain text. */
function inventoryRecord(item: InventoryItem) {
  return {
    name: item.name, kind: item.ai_kind, category: item.category.label, surface: item.surface.label, location: item.location?.full ?? item.location?.label ?? "",
    state: item.state.label, decision: decisionLabel(item.review.status), flagged: item.review.flagged ? "yes" : "no", sources: item.sources.map(source => source.name).join(", "),
    evidence_count: item.evidence_count, first_seen: isoTime(item.first_seen), last_seen: isoTime(item.last_seen), last_activity: isoTime(item.last_activity), key: item.key,
  };
}

/** Every AI item the overview's filters and time window match, in pages of 200, up to the export cap. */
async function collectInventory(filters: InventoryFilters): Promise<ExportRows> {
  const records: Record<string, unknown>[] = [];
  let cursor: string | undefined;
  let total = 0;
  do {
    const response = await tallyFetch(`/ai-inventory?${inventoryQuery(filters, { limit: "200", cursor })}`, { cache: "no-store" });
    if (!response.ok) throw new Error("The AI inventory could not be read for the export. Try again.");
    const page = await response.json() as InventoryPage;
    if (!Array.isArray(page.items)) throw new Error("The AI inventory could not be read for the export. Try again.");
    total = page.total;
    records.push(...page.items.map(inventoryRecord));
    cursor = page.next_cursor ?? undefined;
  } while (cursor && records.length < MAX_EXPORT_ROWS);
  return { columns: inventoryColumns, records: records.slice(0, MAX_EXPORT_ROWS), total };
}

const currentHash = () => typeof window === "undefined" ? "" : window.location.hash;

/** The overview: one backend-grouped AI inventory as a map (default) or list, and the raw event stream. */
export function ConnectorOverview() {
  const params = useSearchParams();
  const pathname = usePathname();
  const [initial] = useState(() => readOverviewParams(new URLSearchParams(params.toString()), currentHash()));
  const [filters, setFilters] = useState<InventoryFilters>(initial.filters);
  const [query, setQuery] = useState(initial.filters.q);
  const [view, setView] = useState<OverviewView>(initial.view);
  const [status, setStatus] = useState<EventAuthorizationStatus>(initial.status);
  const [itemKey, setItemKey] = useState<string | null>(initial.item);
  const [events, setEvents] = useState({ query: initial.view === "events" ? initial.filters.q : "", revision: 0 });
  // `fresh` asks the server to rebuild from the estate (Refresh, new data); a decision only
  // refetches, and the server refreshes review state on its own.
  const [{ revision, fresh, epoch }, setReload] = useState({ revision: 0, fresh: false, epoch: 0 });
  const [synced, setSynced] = useState(params.toString());
  const user = useCurrentUser();

  const legacy = view === "events" && status !== "all" ? `view=${status === "authorization_queue" ? "authorization" : status}` : "";
  const target = [overviewSearch(filters, view, itemKey).slice(1), legacy].filter(Boolean).join("&");
  // Links into the overview (sidebar, findings, bookmarks) replace the current state; the
  // URL this component writes for its own state does not.
  const search = params.toString();
  if (search !== synced) {
    setSynced(search);
    if (search !== target) {
      const next = readOverviewParams(new URLSearchParams(search), currentHash());
      setFilters(next.filters); setQuery(next.filters.q); setView(next.view); setStatus(next.status); setItemKey(next.item);
      if (next.view === "events") setEvents(old => ({ query: next.filters.q, revision: old.revision + 1 }));
    }
  }
  useEffect(() => {
    const hash = view === "events" ? "#findings" : "";
    if (window.location.search.slice(1) === target && window.location.hash === hash) return;
    window.history.replaceState(null, "", `${pathname}${target ? `?${target}` : ""}${hash}`);
  }, [target, view, pathname]);
  useEffect(() => {
    if (query === filters.q) return;
    const timer = window.setTimeout(() => setFilters(old => ({ ...old, q: query.slice(0, 256) })), 300);
    return () => window.clearTimeout(timer);
  }, [query, filters.q]);

  const page = useInventoryPage(filters, revision, fresh, epoch);
  const graph = useInventoryGraph(filters, revision, view === "map", fresh);
  const detail = useInventoryItem(itemKey, filters.window, revision);
  const facets = page.data?.facets;
  const reload = () => setReload(old => ({ revision: old.revision + 1, fresh: true, epoch: old.revision + 1 }));
  const refetch = () => setReload(old => ({ ...old, revision: old.revision + 1, fresh: false }));
  const opener = useRef<{ element: HTMLElement | null; key: string } | null>(null);
  function openItem(key: string) {
    const active = document.activeElement;
    opener.current = { element: active instanceof HTMLElement && active !== document.body ? active : null, key };
    setItemKey(key);
  }
  function returnFocus() {
    const origin = opener.current;
    const target = origin?.element?.isConnected ? origin.element : origin ? document.querySelector<HTMLElement>(`[data-inventory-key="${CSS.escape(origin.key)}"] button`) : null;
    target?.focus();
  }
  function showEvent(observationId: string) { setItemKey(null); setView("events"); setStatus("all"); setEvents(old => ({ query: observationId, revision: old.revision + 1 })); }
  function showAll(node: InventoryGraphNode, parent?: InventoryGraphNode) {
    const category = node.category ?? parent?.category;
    const location = node.kind === "location" && node.location_kind !== "none" ? node.search ?? node.label : "";
    const next = { ...filters, category: category ? [category] : filters.category, q: location || filters.q };
    setFilters(next); setQuery(next.q); setView("list");
  }
  const clear = () => { setFilters({ ...defaultFilters, window: filters.window }); setQuery(""); };
  const filtered = activeFilterCount(filters) > 0;

  // With nothing found yet there is nothing to chart or list, so the page shows only what to do next.
  const noData = Boolean(user && !filtered && page.data?.total === 0);
  const mapView = view === "map" && !noData;
  const exportMenu = <ExportMenu dataset="inventory" align="right" title="Export AI inventory" ranges={exportRanges} defaultRange={String(filters.window)} disabled={page.loading || Boolean(page.error) || !page.data?.total}
    collect={range => collectInventory({ ...filters, window: Number(range ?? filters.window) })}
    note="The time range limits recent activity; installed or configured AI is always included."
    filters={range => describeFilters([`Last ${range ?? filters.window} days`, filters.category.length > 0 && `category ${filters.category.join(", ")}`, filters.surface.length > 0 && `surface ${filters.surface.join(", ")}`, filters.evidence.length > 0 && `evidence ${filters.evidence.join(", ")}`, filters.review && `review ${filters.review}`, filters.q && `search "${filters.q.slice(0, 80)}"`])}/>;
  // The freshness status lives in the topbar beside the theme toggle; inline if the topbar slot is missing.
  // Phones have no room beside the title, so there the status sits above the content instead.
  const wide = useSyncExternalStore(subscribeWide, () => window.matchMedia("(min-width: 768px)").matches, () => false);
  const slot = useSyncExternalStore(subscribeNothing, () => wide ? document.getElementById("topbar-slot") : null, () => null);
  const tabs = <div role="group" aria-label="Overview view" className="inline-flex h-8 shrink-0 items-center rounded-lg border border-border bg-card p-0.5">
    {views.map(option => <button key={option.value} type="button" aria-pressed={view === option.value} onClick={() => setView(option.value)} className={`inline-flex h-6 items-center gap-1.5 rounded-md px-2.5 text-xs font-semibold ${view === option.value ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-foreground"}`}><option.icon aria-hidden="true" className="size-3.5"/>{option.label}</button>)}
  </div>;
  const statusNode = <OverviewDataStatus asOf={page.data?.as_of} latestActivity={page.data?.items[0]?.last_activity ?? null} loading={page.loading} revision={revision} onReload={reload} notes={page.data ? [page.data.scope.inventory, ...page.data.limits] : []}/>;

  const welcome = noData && user?.role === "admin";
  return <div className={mapView ? "flex h-[calc(100dvh-5rem)] min-h-[480px] min-w-0 flex-col gap-1.5" : welcome ? "flex min-h-[calc(100dvh-5rem)] min-w-0 flex-col gap-3" : "min-w-0 space-y-3"}>
    {welcome ? <div className="grid items-stretch gap-4 lg:grid-cols-2">
      <LocalHostScan variant="card" isAdmin onScanned={reload}/>
      <SampleData empty onChanged={reload}/>
    </div> : null}
    {user?.role === "admin" && !filtered ? <ScanGapsNotice revision={revision}/> : null}
    {page.data?.scan_limited ? <p role="status" className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs">The estate exceeds the overview&apos;s read limit. Totals and search cover the records read so far, not the whole estate. Narrow the view with filters.</p> : null}
    {noData ? <OverviewEmpty/> : view === "events" ? <>
      <section id="findings" tabIndex={-1} aria-label="Overview findings" className="min-w-0 scroll-mt-20">
        <EventStream key={events.revision} leading={tabs} initialQuery={events.query} refreshToken={revision} status={status} onStatusChange={setStatus} onReviewed={refetch} onReload={reload}/>
      </section>
    </> : <>
      <InventoryToolbar leading={tabs} trailing={exportMenu} reviewCounts={facets?.review} filters={filters} query={query} onQuery={setQuery} onChange={next => { setFilters(next); setQuery(next.q); }} categories={facets?.category ?? []} surfaces={facets?.surface ?? []} evidence={facets?.evidence ?? []}/>
      {mapView
        ? <div className="relative min-h-0 flex-1"><InventoryMap graph={graph.data} facets={facets} categoryFilter={filters.category} onCategoryFilter={category => setFilters(old => ({ ...old, category }))} loading={graph.loading} error={graph.error} filtered={filtered} onOpen={openItem} onShowAll={showAll} onRetry={reload}/></div>
        : <InventoryList page={page.data} loading={page.loading} error={page.error} filtered={filtered} pageNumber={page.page} pageSize={page.pageSize} onOpen={openItem} windowDays={filters.window} onDecided={refetch} onNext={page.next} onPrevious={page.previous} onRetry={page.retry} onClear={clear}/>}
    </>}
    {slot ? createPortal(statusNode, slot) : <div className="flex justify-end">{statusNode}</div>}
    <InventoryDrawer itemKey={itemKey} detail={detail.data} preview={page.data?.items.find(row => row.key === itemKey)} loading={detail.loading} error={detail.error} onClose={() => setItemKey(null)} onOpen={setItemKey} onEvent={showEvent} onChanged={refetch} returnFocus={returnFocus}/>
  </div>;
}
