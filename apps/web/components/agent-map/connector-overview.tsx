"use client";
import { useEffect, useRef, useState } from "react";
import { usePathname, useSearchParams } from "next/navigation";
import { List, Network, ScrollText } from "lucide-react";
import { defaultFilters, activeFilterCount, overviewSearch, readOverviewParams, type InventoryFilters, type InventoryGraphNode, type OverviewView } from "../../lib/ai-inventory";
import type { EventAuthorizationStatus } from "../../lib/event-stream";
import { useCurrentUser } from "../../lib/current-user";
import { LocalHostScan } from "../local-host-scan";
import { EventStream } from "../event-stream";
import { SampleData } from "../sample-data";
import { OverviewDataStatus } from "./overview-data-status";
import { InventoryToolbar } from "../ai-inventory/inventory-toolbar";
import { InventoryList } from "../ai-inventory/inventory-list";
import { InventoryDrawer } from "../ai-inventory/inventory-drawer";
import { InventoryMap } from "../ai-inventory/inventory-map";
import { ReviewStrip } from "../ai-inventory/review-strip";
import { useInventoryGraph, useInventoryItem, useInventoryPage } from "../ai-inventory/use-ai-inventory";

const views: Array<{ value: OverviewView; label: string; icon: typeof List }> = [
  { value: "map", label: "Map", icon: Network },
  { value: "list", label: "List", icon: List },
  { value: "events", label: "Events", icon: ScrollText },
];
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
  const [{ revision, fresh }, setReload] = useState({ revision: 0, fresh: false });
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

  const page = useInventoryPage(filters, revision, fresh);
  const graph = useInventoryGraph(filters, revision, view === "map", fresh);
  const detail = useInventoryItem(itemKey, filters.window, revision);
  const facets = page.data?.facets;
  const reload = () => setReload(old => ({ revision: old.revision + 1, fresh: true }));
  const refetch = () => setReload(old => ({ revision: old.revision + 1, fresh: false }));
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
    const surface = node.surface ?? parent?.surface;
    const location = node.kind === "location" && node.location_kind !== "none" ? node.label.replace(/ \(source address, not a unique device\)$/, "") : "";
    const next = { ...filters, surface: surface ? [surface] : filters.surface, q: location || filters.q };
    setFilters(next); setQuery(next.q); setView("list");
  }
  const clear = () => { setFilters({ ...defaultFilters, window: filters.window }); setQuery(""); };
  const filtered = activeFilterCount(filters) > 0;

  return <div className="min-w-0 space-y-4">
    <header className="flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        <h2 className="text-lg font-semibold">AI inventory</h2>
        <p className="mt-0.5 max-w-3xl text-xs leading-relaxed text-muted-foreground">Which AI is present or observed, where, on what evidence, and which identities sources associate with it. {`Activity evidence from the last ${filters.window} days; installed and configured inventory uses current source membership.`}</p>
      </div>
      <div className="w-full sm:w-[22rem]"><OverviewDataStatus asOf={page.data?.as_of} latestActivity={page.data?.items[0]?.last_activity ?? null} loading={page.loading} revision={revision} onReload={reload}/></div>
    </header>
    {user && !filtered && page.data?.total === 0 ? <LocalHostScan empty isAdmin={user.role === "admin"} onScanned={reload}/> : null}
    {user?.role === "admin" && !filtered && page.data?.total === 0 ? <SampleData onChanged={reload}/> : null}
    {page.data?.scan_limited ? <p role="status" className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs">The estate exceeds the overview&apos;s read limit. Totals and search cover the records read so far, not the whole estate. Narrow the view with filters.</p> : null}
    {view !== "events" ? <ReviewStrip facets={facets?.review} review={filters.review} onChange={review => setFilters(old => ({ ...old, review }))}/> : null}
    <div role="group" aria-label="Overview view" className="inline-flex rounded-lg border border-border bg-card p-0.5">
      {views.map(option => <button key={option.value} type="button" aria-pressed={view === option.value} onClick={() => setView(option.value)} className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold ${view === option.value ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-foreground"}`}><option.icon aria-hidden="true" className="size-3.5"/>{option.label}</button>)}
    </div>
    {view === "events" ? <section id="findings" tabIndex={-1} aria-label="Overview findings" className="min-w-0 scroll-mt-20 space-y-3">
      <p className="text-xs text-muted-foreground">Raw retained events with authorization review. Use the inventory for the consolidated view; these rows are individual observations.</p>
      <EventStream key={events.revision} initialQuery={events.query} refreshToken={revision} status={status} onStatusChange={setStatus} onReviewed={refetch} onReload={reload}/>
    </section> : <>
      <InventoryToolbar filters={filters} query={query} onQuery={setQuery} onChange={next => { setFilters(next); setQuery(next.q); }} surfaces={facets?.surface ?? []} evidence={facets?.evidence ?? []}/>
      {view === "map"
        ? <InventoryMap graph={graph.data} loading={graph.loading} error={graph.error} filtered={filtered} onOpen={openItem} onShowAll={showAll} onRetry={reload}/>
        : <InventoryList page={page.data} loading={page.loading} error={page.error} filtered={filtered} pageNumber={page.page} pageSize={page.pageSize} onOpen={openItem} onNext={page.next} onPrevious={page.previous} onRetry={page.retry} onClear={clear}/>}
      {page.data?.limits.length ? <details className="text-xs text-muted-foreground"><summary className="cursor-pointer">About this view</summary><ul className="mt-2 list-disc space-y-1 pl-5">{[page.data.scope.inventory, ...page.data.limits].map(limit => <li key={limit}>{limit}</li>)}</ul></details> : null}
    </>}
    <InventoryDrawer itemKey={itemKey} detail={detail.data} preview={page.data?.items.find(row => row.key === itemKey)} loading={detail.loading} error={detail.error} onClose={() => setItemKey(null)} onOpen={setItemKey} onEvent={showEvent} onChanged={refetch} returnFocus={returnFocus}/>
  </div>;
}
