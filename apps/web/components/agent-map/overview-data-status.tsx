"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { ChevronDown, Clock3, RefreshCw, X } from "lucide-react";
import { relativeTime } from "../../lib/ai-inventory";
import { browserTimeZone, formatDateTime } from "../../lib/datetime";
import { syncAllConnectors, tallyFetch, type ConnectorStatesResponse } from "../../lib/tally";
import { eventLabel } from "../../lib/event-stream";
import { Button } from "../ui/button";

export function OverviewDataStatus({ asOf, latestActivity, loading, revision, onReload, notes = [] }: {
  /** Time the server grouped the inventory being shown. */
  asOf?: number;
  /** Most recent evidence among the shown results, as reported by the server. */
  latestActivity?: number | null;
  loading: boolean;
  revision: number;
  onReload: () => void;
  /** Scope and limits of what the view shows. */
  notes?: string[];
}) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLElement>(null);
  const [connectors, setConnectors] = useState<ConnectorStatesResponse | null>(null);
  const [connectorError, setConnectorError] = useState(false);
  const [requesting, setRequesting] = useState(false);
  const [notice, setNotice] = useState<{ error: boolean; message: string } | null>(null);
  const timers = useRef<ReturnType<typeof setTimeout>[]>([]);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; timers.current.forEach(clearTimeout); };
  }, []);
  useEffect(() => {
    if (!open) return;
    const away = (event: MouseEvent) => { if (!root.current?.contains(event.target as Node)) setOpen(false); };
    const escape = (event: KeyboardEvent) => { if (event.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", away); document.addEventListener("keydown", escape);
    return () => { document.removeEventListener("mousedown", away); document.removeEventListener("keydown", escape); };
  }, [open]);
  useEffect(() => {
    const controller = new AbortController();
    void tallyFetch("/connectors", { cache: "no-store", signal: controller.signal }).then(async response => {
      if (!response.ok) throw new Error("Connector status unavailable");
      const next: ConnectorStatesResponse = await response.json();
      if (!Array.isArray(next.items)) throw new Error("Invalid connector status");
      if (!controller.signal.aborted) { setConnectors(next); setConnectorError(false); }
    }).catch(() => { if (!controller.signal.aborted) setConnectorError(true); });
    return () => controller.abort();
  }, [revision]);

  async function collect() {
    if (requesting) return;
    setRequesting(true); setNotice(null);
    const result = await syncAllConnectors();
    if (!mounted.current) return;
    setRequesting(false);
    if (!result.ok) { setNotice({ error: true, message: result.error }); return; }
    const { triggered, skipped_leased, skipped_paused } = result.data;
    const skipped = [skipped_leased ? `${skipped_leased} already running` : "", skipped_paused ? `${skipped_paused} paused` : ""].filter(Boolean).join("; ");
    setNotice({ error: false, message: triggered
      ? `Refresh requested for ${triggered} source${triggered === 1 ? "" : "s"}. Collection runs in the background; this view will check for results over the next minute.${skipped ? ` Skipped: ${skipped}.` : ""}`
      : `No new collection was queued${skipped ? `: ${skipped}` : "; no scheduled sources are configured"}.` });
    timers.current.forEach(clearTimeout);
    onReload();
    if (triggered || skipped_leased) timers.current = [3_000, 8_000, 15_000, 30_000, 60_000].map(delay => setTimeout(onReload, delay));
  }

  const sourceName = (id: string) => { const source = connectors?.items.find(item => item.connector_instance_id === id); return source?.friendly_name || source?.display_name || "OAuth"; };
  const latestSync = connectors?.items.reduce<string | null>((latest, source) => source.last_success_at && (!latest || Date.parse(source.last_success_at) > Date.parse(latest)) ? source.last_success_at : latest, null);
  const attention = connectors?.items.filter(source => source.health === "error" || source.health === "delayed").length ?? 0;
  const label = latestActivity ? relativeTime(latestActivity) : loading ? "Checking evidence…" : "No evidence in this view";
  return <section ref={root} aria-label="Data freshness" className="relative flex shrink-0 items-center gap-1.5">
    <button type="button" aria-label="Data freshness details" aria-expanded={open} onClick={() => setOpen(value => !value)} title="Most recent evidence in the current view"
      className={`inline-flex h-8 items-center gap-2 rounded-md border bg-card px-2.5 text-xs transition-colors hover:border-muted-foreground/50 ${open ? "border-primary ring-2 ring-primary/20" : "border-border"}`}>
      <Clock3 aria-hidden="true" className="size-3.5 text-primary"/>
      {latestActivity ? <><span className="hidden text-muted-foreground xl:inline">Latest evidence</span><time className="font-semibold" dateTime={new Date(latestActivity).toISOString()} title={`${formatDateTime(latestActivity)} (${browserTimeZone()})`}>{label}</time></> : <span className="font-medium">{label}</span>}
      {attention ? <span aria-label={`${attention} sources need attention`} className="size-1.5 rounded-full bg-amber-500"/> : null}
      <ChevronDown aria-hidden="true" className={`size-3 transition-transform ${open ? "rotate-180" : ""}`}/>
    </button>
    <Button type="button" size="icon-sm" variant="outline" className="size-8" aria-label="Refresh overview" title="Reload view" disabled={loading} onClick={onReload}><RefreshCw aria-hidden="true" className={`size-3.5 ${loading ? "animate-spin" : ""}`}/></Button>
    <Button type="button" size="sm" className="h-8" disabled={requesting} onClick={() => void collect()}>{requesting ? "Requesting…" : "Refresh data"}</Button>
    {open ? (
      <div className="absolute right-0 top-full z-40 mt-2 max-h-[min(70dvh,34rem)] w-[min(26rem,calc(100vw-2rem))] space-y-2 overflow-y-auto rounded-xl border border-border bg-card p-3 text-[11px] shadow-lg">
        <div><p className="text-muted-foreground">Most recent successful source sync</p><p className="mt-1 font-medium">{connectorError ? "Source status unavailable" : latestSync ? <Timestamp value={latestSync}/> : connectors ? "No successful sync recorded" : "Checking sources…"}</p></div>
        <p className="text-muted-foreground">Inventory grouped at {asOf ? <Timestamp value={asOf}/> : "Checking saved results…"}.</p>
        {connectors?.software_coverage?.map(coverage => <div key={coverage.connector_instance_id} className="rounded-lg border border-border p-2">
          <p className="font-semibold">{connectors.items.find(source => source.connector_instance_id === coverage.connector_instance_id)?.friendly_name || connectors.items.find(source => source.connector_instance_id === coverage.connector_instance_id)?.display_name || "MDM"} · Software coverage</p>
          <p className="mt-1">Complete for {coverage.complete} of {coverage.devices} reported devices.{coverage.access_denied ? ` Access denied: ${coverage.access_denied}.` : ""}{coverage.incomplete ? ` Incomplete: ${coverage.incomplete}.` : ""}{coverage.not_collected ? ` Not collected: ${coverage.not_collected}.` : ""}{coverage.unsupported ? ` Unsupported: ${coverage.unsupported}.` : ""}{coverage.stale ? ` Stale: ${coverage.stale}.` : ""}</p>
          <p className="mt-1 text-muted-foreground">Coverage reflects the MDM dataset. Devices may have additional software the MDM does not report.</p>
        </div>)}
        {connectors?.oauth_runs?.map(run => <div key={run.run_id} className="rounded-lg border border-border p-2" aria-label="Application collection progress">
          <p className="font-semibold">{sourceName(run.connector_instance_id)} · {eventLabel(run.status)}</p>
          <p>{run.pages} pages collected · {run.complete_scopes}/{run.scopes} scopes complete{run.failed_scopes ? ` · ${run.failed_scopes} need attention` : ""}.</p>
          <p>{run.examined} records examined; {run.matched} matching records.</p>
          <p className="text-muted-foreground">Started <Timestamp value={run.started_at}/> · Updated <Timestamp value={run.updated_at}/></p>
          <p className="text-muted-foreground">Each scope becomes current after its final page. Interrupted scopes keep the previous complete inventory.</p>
        </div>)}
        {connectors?.oauth_coverage?.map(coverage => <div key={`${coverage.connector_instance_id}:${coverage.dataset}`} className="rounded-lg border border-border p-2"><p className="font-semibold">{sourceName(coverage.connector_instance_id)} · {eventLabel(coverage.dataset)}</p><p>Complete scopes: {coverage.complete}/{coverage.scopes}. Collecting: {coverage.collecting ?? 0}. Denied: {coverage.access_denied}. Incomplete: {coverage.incomplete}. Not collected: {coverage.not_collected}. Unsupported: {coverage.unsupported}. Stale: {coverage.stale}.</p><p className="text-muted-foreground">{coverage.pages ?? 0} pages; {coverage.examined} examined; {coverage.matched} matching records. Consent and authentication are not AI usage.</p><p className="text-muted-foreground">Last complete: {coverage.last_complete ? <Timestamp value={coverage.last_complete}/> : "Not recorded"}. Last attempt: <Timestamp value={coverage.last_attempt}/>.</p></div>)}
        {connectors?.saas_inventory_runs?.map(run => <div key={run.run_id} className="rounded-lg border border-border p-2" aria-label="SaaS collection progress">
          <p className="font-semibold">{sourceName(run.connector_instance_id)} · {eventLabel(run.status)}</p>
          <p>{run.pages} pages collected · {run.complete_scopes}/{run.scopes} scopes complete{run.failed_scopes ? ` · ${run.failed_scopes} need attention` : ""}.</p>
          <p>{run.examined} records examined; {run.matched} matching records.</p>
          <p className="text-muted-foreground">Started <Timestamp value={run.started_at}/> · Updated <Timestamp value={run.updated_at}/></p>
          <p className="text-muted-foreground">Each scope becomes current after its final page. Interrupted scopes keep the previous complete inventory.</p>
        </div>)}
        {connectors?.saas_inventory_coverage?.map(coverage => <div key={`${coverage.connector_instance_id}:${coverage.dataset}`} className="rounded-lg border border-border p-2"><p className="font-semibold">{sourceName(coverage.connector_instance_id)} · {eventLabel(coverage.dataset)}</p><p>Complete scopes: {coverage.complete}/{coverage.scopes}. Collecting: {coverage.collecting ?? 0}. Denied: {coverage.access_denied}. Incomplete: {coverage.incomplete}. Not collected: {coverage.not_collected}. Unsupported: {coverage.unsupported}. Stale: {coverage.stale}.</p><p className="text-muted-foreground">{coverage.pages ?? 0} pages; {coverage.examined} examined; {coverage.matched} matching records. Installation and assignment are not AI usage.</p><p className="text-muted-foreground">Last complete: {coverage.last_complete ? <Timestamp value={coverage.last_complete}/> : "Not recorded"}. Last attempt: <Timestamp value={coverage.last_attempt}/>.</p></div>)}
        {notes.length ? <div><p className="font-semibold text-foreground">About this view</p><ul className="mt-1 list-disc space-y-1 pl-4 text-muted-foreground">{notes.map(note => <li key={note}>{note}</li>)}</ul></div> : null}
        <p className="leading-relaxed text-muted-foreground">Reload view checks saved results. Refresh data asks scheduled sources to collect new data.</p>
        <Link href="/connectors" className="inline-block font-medium text-primary hover:underline">{attention ? `${attention} ${attention === 1 ? "source needs" : "sources need"} attention · ` : ""}Manage sources</Link>
      </div>
    ) : null}
    {notice ? <div role={notice.error ? "alert" : "status"} className={`absolute right-0 top-full z-30 mt-2 flex w-[min(24rem,calc(100vw-2rem))] items-start gap-2 rounded-lg border p-2.5 text-[11px] leading-relaxed shadow-lg ${notice.error ? "border-destructive/30 bg-card text-destructive" : "border-border bg-card text-foreground"}`}>
      <p className="min-w-0 flex-1">{notice.message}</p>
      <button type="button" aria-label="Dismiss message" onClick={() => setNotice(null)} className="shrink-0 rounded p-0.5 text-muted-foreground hover:text-foreground"><X aria-hidden="true" className="size-3.5"/></button>
    </div> : null}
  </section>;
}
function Timestamp({ value, compact = false }: { value: string | number; compact?: boolean }) {
  return <time dateTime={new Date(value).toISOString()} title={`${formatDateTime(value)} (${browserTimeZone()})`}>{formatDateTime(value)}{compact ? null : ` (${browserTimeZone()})`}</time>;
}
