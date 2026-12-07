"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import { ChevronRight, Search, UserRound } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { CustomTable, type Column } from "@/components/ui/custom-table";
import { FilterPopover } from "@/components/ui/filter-popover";
import { Select } from "@/components/ui/select";
import { StatusChips, decisionDot } from "@/components/ui/status-chips";
import { EventDetails, EventStatusBadge } from "./event-details";
import { tallyFetch } from "../lib/tally";
import { connectorTypeLabel } from "../lib/connector-catalog";
import { authorizationFilters, eventDestination, eventKinds, eventLabel, eventModels, eventPerson, eventProviders, eventStatus, sourceAddresses, type EventAuthorizationStatus, type EventRow, type EventStreamResponse } from "../lib/event-stream";
import { browserTimeZone, formatDate, formatDateTime, formatTime } from "../lib/datetime";
import { ExportMenu, type ExportRange, type ExportRows } from "./export-buttons";
import { describeFilters, MAX_EXPORT_ROWS } from "../lib/export";

const defaults = { q: "", window: "all", kind: "", connector_id: "", outcome: "", from: "", until: "" };
const badRange = (filters: typeof defaults) => filters.window === "custom" && (!filters.from || !filters.until || new Date(filters.from) > new Date(filters.until));
const fieldLabel = "grid gap-1.5 text-xs font-semibold text-muted-foreground";
const statusChips = authorizationFilters.map(filter => ({ value: filter.value, label: filter.label, solid: filter.value === "all", dot: filter.value === "all" ? undefined : decisionDot[filter.value] }));
const windows = [["all", "All retained events"], ["24", "Last 24 hours"], ["168", "Last 7 days"], ["720", "Last 30 days"], ["custom", "Custom range"]].map(([value, label]) => ({ value, label }));
const orders = [{ value: "newest", label: "Newest first" }, { value: "oldest", label: "Oldest first" }];

const exportColumns = ["observed_at", "authorization", "event_type", "person", "endpoint", "source_ips", "ai_provider", "model", "destination", "connector", "connector_type", "observation_id"];
const windowLabel = (value: string) => windows.find(window => window.value === value)?.label ?? value;

function eventRows(data: EventStreamResponse): EventRow[] {
  return data.items.map(event => ({ event, saas_inventory: data.saas_inventory_states?.[event.observation_id], oauth: data.oauth_states?.[event.observation_id], software: data.software_states?.[event.observation_id], mcp: data.mcp_decisions?.[event.observation_id], findings: data.findings.filter(f => f.observation_id === event.observation_id), connector: data.sources.find(source => source.connector_id === event.connector.instance_id)?.label ?? connectorTypeLabel(event.connector.connector_type) }));
}

/** One flat line per event, the same fields the table shows, in plain text. */
function exportRecord(row: EventRow) {
  const { event } = row;
  return {
    observed_at: event.observed_at, authorization: eventLabel(eventStatus(row)), event_type: eventLabel(event.kind), person: eventPerson(event) ?? "",
    endpoint: event.actor?.hostname ?? "", source_ips: sourceAddresses(event).join(" "), ai_provider: eventProviders(row).join(", "), model: eventModels(row).join(", "),
    destination: eventDestination(event) ?? "", connector: row.connector, connector_type: connectorTypeLabel(event.connector.connector_type), observation_id: event.observation_id,
  };
}

/** The request for one page of events under `filters`; `anchor` pins the snapshot so pages do not shift. */
function eventParams(filters: typeof defaults, status: EventAuthorizationStatus, sort: string, anchor: number, page: number, size: number) {
  const params = new URLSearchParams({ page: String(page), page_size: String(size), sort, snapshot: String(anchor), status });
  for (const field of ["q", "kind", "connector_id", "outcome"] as const) if (filters[field]) params.set(field, filters[field]);
  if (filters.window === "custom") {
    if (filters.from) params.set("from", String(new Date(filters.from).getTime()));
    if (filters.until) params.set("until", String(new Date(filters.until).getTime()));
  } else if (filters.window !== "all") {
    params.set("from", String(anchor - Number(filters.window) * 60 * 60 * 1000));
  }
  return params;
}

export function EventStream({ refreshToken = 0, status, onStatusChange, initialQuery = "", onReviewed, pinnedSnapshot, onReload, waitingForSnapshot = false, leading }: { refreshToken?: number; status: EventAuthorizationStatus; onStatusChange: (status: EventAuthorizationStatus) => void; initialQuery?: string; onReviewed?: () => void; pinnedSnapshot?: number; onReload?: () => void; waitingForSnapshot?: boolean; /** Sits at the start of the toolbar row, for the view tabs. */ leading?: ReactNode }) {
  const initialFilters = { ...defaults, q: initialQuery };
  const [draft, setDraft] = useState(initialFilters);
  const [request, setRequest] = useState({ filters: initialFilters, status, page: 1, size: 100, sort: "newest", revision: 0 });
  if (request.status !== status) setRequest({ ...request, status, page: 1, revision: request.revision + 1 });
  const [result, setResult] = useState<{ key: string; data: EventStreamResponse } | null>(null);
  const [failure, setFailure] = useState<{ key: string; message: string } | null>(null);
  const [formError, setFormError] = useState("");
  const [detail, setDetail] = useState<EventRow | null>(null);
  const snapshot = useRef<{ scope: string; value: number } | null>(null);
  const key = JSON.stringify([request, refreshToken, pinnedSnapshot, waitingForSnapshot]);
  const data = result?.data;
  const error = failure?.key === key ? failure.message : "";
  const loading = waitingForSnapshot || result?.key !== key && !error;

  useEffect(() => {
    if (waitingForSnapshot) return;
    const controller = new AbortController();
    const scope = JSON.stringify([request.filters, request.status, request.revision, refreshToken, pinnedSnapshot]);
    const anchor = pinnedSnapshot ?? (snapshot.current?.scope === scope ? snapshot.current.value : Date.now());
    const params = eventParams(request.filters, request.status, request.sort, anchor, request.page, request.size);
    async function load() {
      try {
        const response = await tallyFetch(`/event-stream?${params}`, { cache: "no-store", signal: controller.signal });
        if (!response.ok) throw new Error("Events are unavailable. Retry to load this page.");
        const next: EventStreamResponse = await response.json();
        if (!Array.isArray(next.items) || !Array.isArray(next.sources) || !Array.isArray(next.findings) || !Number.isFinite(next.total) || !Number.isFinite(next.snapshot)) throw new Error("Events are unavailable. Retry to load this page.");
        if (!controller.signal.aborted) { snapshot.current = { scope, value: next.snapshot }; setResult({ key, data: next }); setFailure(null); }
      } catch (cause) {
        if (!controller.signal.aborted) setFailure({ key, message: cause instanceof Error ? cause.message : "Events are unavailable." });
      }
    }
    void load();
    return () => controller.abort();
  }, [key, request, refreshToken, pinnedSnapshot, waitingForSnapshot]);

  function refresh() { snapshot.current = null; setRequest(old => ({ ...old, page: 1, revision: old.revision + 1 })); onReload?.(); }
  function apply(filters: typeof defaults) {
    if (badRange(filters)) { setFormError("Choose a start and end time, with the end after the start."); return; }
    setFormError(""); snapshot.current = null;
    setRequest(old => ({ ...old, filters, page: 1, revision: old.revision + 1 }));
  }
  const rows: EventRow[] = data ? eventRows(data) : [];
  /** Every event the applied filters match, not only the page on screen: pages of 500, up to the export cap. */
  async function collectExport(range?: string): Promise<ExportRows> {
    const filters = range ? { ...request.filters, window: range } : request.filters;
    const anchor = data?.snapshot ?? Date.now();
    const records: Record<string, unknown>[] = [];
    let total = 0;
    for (let page = 1; records.length < MAX_EXPORT_ROWS; page += 1) {
      const response = await tallyFetch(`/event-stream?${eventParams(filters, request.status, request.sort, anchor, page, 500)}`, { cache: "no-store" });
      if (!response.ok) throw new Error("Events could not be read for the export. Try again.");
      const next: EventStreamResponse = await response.json();
      if (!Array.isArray(next.items) || !Number.isFinite(next.total)) throw new Error("Events could not be read for the export. Try again.");
      total = next.total;
      records.push(...eventRows(next).map(exportRecord));
      if (page >= next.total_pages) break;
    }
    return { columns: exportColumns, records: records.slice(0, MAX_EXPORT_ROWS), total };
  }
  const exportRanges: ExportRange[] = [{ value: "all", label: "All", detail: "Every retained event." }, { value: "24", label: "24 hours", days: 1 }, { value: "168", label: "7 days", days: 7 }, { value: "720", label: "30 days", days: 30 }, ...(request.filters.window === "custom" ? [{ value: "custom", label: "Custom", detail: "The custom dates in your filters." }] : [])];
  const exportFilters = (range = request.filters.window) => describeFilters([request.status !== "all" && eventLabel(request.status), range !== "all" && windowLabel(range), request.filters.kind && `type ${request.filters.kind}`, request.filters.connector_id && "one connector", request.filters.outcome && `outcome "${request.filters.outcome.slice(0, 80)}"`, request.filters.q && `search "${request.filters.q.slice(0, 80)}"`, request.sort === "oldest" && "oldest first"]);
  const active = request.status !== "all" || Object.entries(request.filters).some(([field, value]) => value !== defaults[field as keyof typeof defaults]);
  const columns: Column<EventRow>[] = [
    { header: "Date", sortKey: "observed_at", className: "w-[104px]", cell: ({ event }) => <time dateTime={event.observed_at} title={`${formatDateTime(event.observed_at)} (${browserTimeZone()})`} className="text-xs tabular-nums"><span className="block font-medium">{formatDate(event.observed_at)}</span><span className="mt-1 block text-[11px] text-muted-foreground">{formatTime(event.observed_at)}</span></time> },
    { header: "Authorization", className: "w-[148px]", cell: row => <EventStatusBadge status={eventStatus(row)}/> },
    { header: "Person", className: "w-[16%]", cell: ({ event }) => <div className="flex min-w-0 items-center gap-2.5"><span className="flex size-7 shrink-0 items-center justify-center rounded-lg bg-primary/8 text-primary"><UserRound className="size-3.5"/></span><Cell primary={eventPerson(event)} fallback="Not identified" secondary={event.actor?.identity?.source_subject_kind === "source_user_id" && !event.actor.identity.email ? "Source user ID" : undefined}/></div> },
    { header: "Endpoint", className: "w-[13%]", cell: ({ event }) => <Cell primary={event.actor?.hostname ?? sourceAddresses(event)[0]} secondary={event.actor?.hostname ? sourceAddresses(event).join(" · ") || "IP not reported" : event.actor?.workload?.workload_name ?? event.workload?.workload_name} mono fallback="Endpoint not reported"/> },
    { header: "AI provider / Model", className: "w-[14%]", cell: row => <Cell primary={eventProviders(row).join(", ")} secondary={row.event.mcp ? row.event.mcp.tool_name ?? "Tool not reported" : eventModels(row).join(", ") || "Model not reported"} fallback="Provider not identified"/> },
    { header: "Destination", className: "w-[13%]", cell: ({ event }) => <Cell primary={eventDestination(event)} secondary={event.destination?.port ? `Port ${event.destination.port}` : event.destination?.ip && event.destination.ip !== eventDestination(event) ? event.destination.ip : undefined} mono fallback="Not reported"/> },
    { header: "Connector", className: "w-[10%]", cell: row => <Cell primary={row.connector} secondary={connectorTypeLabel(row.event.connector.connector_type)}/> },
    { header: <span className="sr-only">Details</span>, className: "w-[84px] !px-1", cell: row => <button type="button" aria-label={`View event ${row.event.observation_id}`} title="View activity details" onClick={event => { event.stopPropagation(); setDetail(row); }} className="inline-flex items-center gap-1 rounded-md p-1.5 text-xs font-semibold text-primary hover:bg-muted focus-visible:outline-2 focus-visible:outline-primary">{eventStatus(row) === "authorization_queue" ? "Review" : null}<ChevronRight className="size-3.5"/></button> },
  ];
  const filterCount = [draft.window !== "all", Boolean(draft.kind), Boolean(draft.connector_id), Boolean(draft.outcome), request.sort !== "newest"].filter(Boolean).length;
  const reset = () => { onStatusChange("all"); setDraft(defaults); apply(defaults); };
  const toolbar = <form aria-label="Event filters" onSubmit={event => { event.preventDefault(); apply(draft); }} className="min-w-0 space-y-3">
    {status === "authorization_queue" ? <p className="text-xs leading-relaxed text-muted-foreground">Authorization Queue includes undecided providers, models, MCP servers and tools, plus events with no linked decision. Open a row’s <strong>Review</strong> action to inspect the evidence and record a decision.</p> : null}
    <div className="flex flex-wrap items-center gap-x-2 gap-y-3">
      {leading}
      {leading ? <span aria-hidden="true" className="mx-1 hidden h-5 w-px bg-border sm:block"/> : null}
      <StatusChips label="Authorization status" options={statusChips} value={status} onChange={value => onStatusChange(value as EventAuthorizationStatus)}/>
      <FilterPopover count={filterCount} panelLabel="More event filters" className="sm:w-[26rem]">{close => <>
        <div className="grid gap-3 sm:grid-cols-2">
          <Select label="Time range" neutral="all" options={windows} value={draft.window} onChange={window => setDraft({ ...draft, window })}/>
          <Select label="Event type" placeholder="All event types" options={[{ value: "", label: "All event types" }, ...eventKinds.map(kind => ({ value: kind, label: eventLabel(kind) }))]} value={draft.kind} onChange={kind => setDraft({ ...draft, kind })}/>
          <Select label="Connector" placeholder="All connectors" options={[{ value: "", label: "All connectors" }, ...(draft.connector_id && !data?.sources.some(source => source.connector_id === draft.connector_id) ? [{ value: draft.connector_id, label: draft.connector_id }] : []), ...(data?.sources.map(source => ({ value: source.connector_id, label: source.label })) ?? [])]} value={draft.connector_id} onChange={connector_id => setDraft({ ...draft, connector_id })}/>
          <Select label="Order" neutral="newest" options={orders} value={request.sort} onChange={sort => setRequest(old => ({ ...old, sort, page: 1 }))}/>
        </div>
        <label className={fieldLabel}>Source outcome<Input className="h-9 bg-card text-sm" maxLength={256} placeholder="Action, result, code…" value={draft.outcome} onChange={event => setDraft({ ...draft, outcome: event.target.value })}/></label>
        {draft.window === "custom" ? <div className="grid gap-3 sm:grid-cols-2"><label className={fieldLabel}>From (local time)<Input type="datetime-local" value={draft.from} onChange={event => setDraft({ ...draft, from: event.target.value })}/></label><label className={fieldLabel}>To (local time)<Input type="datetime-local" value={draft.until} onChange={event => setDraft({ ...draft, until: event.target.value })}/></label></div> : null}
        <div className="flex items-center justify-between border-t border-border pt-3">
          <button type="button" onClick={() => { reset(); close(); }} className="text-xs font-semibold text-primary hover:underline">Reset</button>
          <Button type="button" size="sm" onClick={() => { apply(draft); if (!badRange(draft)) close(); }}>Apply filters</Button>
        </div>
      </>}</FilterPopover>
      <label className="relative ml-auto min-w-0 flex-1 basis-44 sm:max-w-[360px]">
        <Search aria-hidden="true" className="pointer-events-none absolute left-2.5 top-2 size-4 text-muted-foreground"/>
        <Input aria-label="Search events" maxLength={256} placeholder="Find person, host, IP, model, tool…" value={draft.q} onChange={event => setDraft({ ...draft, q: event.target.value })} className="h-8 rounded-full bg-card pl-8 text-[13px]"/>
      </label>
      <ExportMenu dataset="events" align="right" title="Export events" ranges={exportRanges} defaultRange={request.filters.window} filters={exportFilters} collect={collectExport} disabled={loading || Boolean(error) || !data?.total}/>
    </div>
    {formError ? <p role="alert" className="text-xs text-destructive">{formError}</p> : null}
    {active ? <p className="flex flex-wrap items-center gap-x-2 text-[11px] text-muted-foreground">Filters applied · Times shown in your local timezone<button type="button" onClick={reset} className="font-semibold text-primary hover:underline">Reset filters</button></p> : null}
    {error ? <div role="alert" className="rounded-lg border border-destructive/20 bg-destructive/5 p-3 text-xs text-destructive">{error} <button type="button" className="underline" onClick={() => setRequest(old => ({ ...old, revision: old.revision + 1 }))}>Retry</button></div> : null}
    {loading ? <span role="status" className="sr-only">Loading activity…</span> : null}
  </form>;
  return <div className="min-w-0 space-y-2">
    {toolbar}
    <CustomTable<EventRow> title="Findings" subtitle="Investigate AI activity by person, endpoint, and service." className="relative min-w-0 !rounded-xl !shadow-none [&>div:first-child]:border-b [&>div:first-child]:border-border [&>div:first-child]:!px-4 [&>div:first-child]:!py-3 [&>div:last-child:not(:first-child)]:!px-5 [&>div:last-child:not(:first-child)]:!py-3 [&>div:last-child:not(:first-child)]:border-border [&>div:last-child:not(:first-child)]:!bg-transparent [&>div:last-child:not(:first-child)]:text-xs" tableClassName="min-w-[860px] table-fixed [&_td]:px-5 [&_td]:py-4 [&_td]:align-top [&_th]:px-5 [&_th]:py-3 [&_th]:text-[11px] [&_th]:font-semibold [&_th]:tracking-wide [&_thead]:border-border [&_thead]:bg-muted/40"
      data={loading || error ? [] : rows} columns={columns} keyExtractor={row => row.event.observation_id}
      onRowClick={setDetail} rowClassName={row => detail?.event.observation_id === row.event.observation_id ? "bg-primary/5" : undefined}
      sortKey="observed_at" sortDir={request.sort === "oldest" ? "asc" : "desc"} onSort={() => setRequest(old => ({ ...old, sort: old.sort === "newest" ? "oldest" : "newest", page: 1 }))}
      currentPage={data?.page ?? 1} totalPages={data?.total_pages ?? 1} totalItemsCount={data?.total ?? 0} pageSize={request.size} pageSizeOptions={[100, 250, 500]} itemsName="events"
      onPageChange={page => setRequest(old => ({ ...old, page }))} onPageSizeChange={size => setRequest(old => ({ ...old, size, page: 1 }))}
      emptyStateTitle={loading ? "Loading activity…" : error ? "Activity unavailable" : "No events match these filters"}
      emptyStateDescription={loading ? "Fetching the matching events." : error ? "Your filters are preserved. Retry to load the table." : "Try a wider time range or reset filters."}/>
    <EventDetails row={detail} onClose={() => setDetail(null)} onReviewed={complete => { if (complete) setDetail(null); if (onReviewed) onReviewed(); else refresh(); }} onInvestigate={query => { setDetail(null); onStatusChange("all"); const filters = { ...defaults, q: query }; setDraft(filters); apply(filters); }}/>
  </div>;
}
function Cell({ primary, secondary, mono, fallback = "Not reported" }: { primary?: string; secondary?: string; mono?: boolean; fallback?: string }) {
  return <div className="min-w-0"><span className={`block truncate text-xs ${primary ? "font-semibold text-foreground" : "font-normal text-muted-foreground"} ${mono && primary ? "font-mono text-[11px]" : ""}`} title={primary}>{primary || fallback}</span>{secondary ? <span className="mt-1 block truncate text-[11px] text-muted-foreground" title={secondary}>{secondary}</span> : null}</div>;
}
