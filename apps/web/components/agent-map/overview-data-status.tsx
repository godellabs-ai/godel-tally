"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { ChevronDown, Clock3, RefreshCw } from "lucide-react";
import { browserTimeZone, formatDateTime } from "../../lib/datetime";
import { syncAllConnectors, tallyFetch, type ConnectorStatesResponse } from "../../lib/tally";
import { eventLabel, type EventStreamResponse } from "../../lib/event-stream";
import { Button } from "../ui/button";

export function OverviewDataStatus({ data, loading, revision, onReload }: {
  data?: EventStreamResponse;
  loading: boolean;
  revision: number;
  onReload: () => void;
}) {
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
  const latestActivity = data?.items.reduce<string | null>((latest, event) => !latest || Date.parse(event.observed_at) > Date.parse(latest) ? event.observed_at : latest, null);
  const latestSync = connectors?.items.reduce<string | null>((latest, source) => source.last_success_at && (!latest || Date.parse(source.last_success_at) > Date.parse(latest)) ? source.last_success_at : latest, null);
  const attention = connectors?.items.filter(source => source.health === "error" || source.health === "delayed").length ?? 0;
  return <section aria-label="Data freshness" className="relative rounded-xl border border-border bg-card/95 p-2.5 shadow-sm backdrop-blur-sm">
    <details className="group">
      <summary aria-label="Data freshness details" className="cursor-pointer list-none pr-36 outline-primary [&::-webkit-details-marker]:hidden">
        <span className="flex items-center gap-1.5 text-[11px] font-semibold text-muted-foreground"><Clock3 aria-hidden="true" className="size-3.5 text-primary"/>Data freshness<ChevronDown aria-hidden="true" className="size-3 transition-transform group-open:rotate-180"/></span>
        <span className="mt-1 block text-[11px] font-medium" title="Latest source activity in this authorization view">{latestActivity ? <Timestamp value={latestActivity} compact/> : loading ? "Checking activity…" : "No activity loaded"}</span>
      </summary>
      <div className="mt-3 space-y-2 border-t border-border/60 pt-3 text-[11px]">
        <div><p className="text-muted-foreground">Most recent successful source sync</p><p className="mt-1 font-medium">{connectorError ? "Source status unavailable" : latestSync ? <Timestamp value={latestSync}/> : connectors ? "No successful sync recorded" : "Checking sources…"}</p></div>
        <p className="text-muted-foreground">Snapshot as of {data ? <Timestamp value={data.snapshot}/> : "Checking saved results…"}.</p>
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
        <p className="leading-relaxed text-muted-foreground">Reload view checks saved results. Refresh data asks scheduled sources to collect new data.</p>
        <Link href="/connectors" className="inline-block font-medium text-primary hover:underline">{attention ? `${attention} ${attention === 1 ? "source needs" : "sources need"} attention · ` : ""}Manage sources</Link>
      </div>
    </details>
    <div className="absolute right-2.5 top-2.5 flex items-center gap-1">
      <Button type="button" size="icon-xs" variant="ghost" aria-label="Refresh overview" title="Reload view" disabled={loading} onClick={onReload}><RefreshCw aria-hidden="true" className={`size-3.5 ${loading ? "animate-spin" : ""}`}/></Button>
      <Button type="button" size="xs" disabled={requesting} onClick={() => void collect()}>{requesting ? "Requesting…" : "Refresh data"}</Button>
    </div>
    {notice ? <p role={notice.error ? "alert" : "status"} className={`mt-2 rounded-lg p-2 text-[11px] leading-relaxed ${notice.error ? "bg-destructive/5 text-destructive" : "bg-primary/5 text-foreground"}`}>{notice.message}</p> : null}
  </section>;
}
function Timestamp({ value, compact = false }: { value: string | number; compact?: boolean }) {
  return <time dateTime={new Date(value).toISOString()} title={`${formatDateTime(value)} (${browserTimeZone()})`}>{formatDateTime(value)}{compact ? null : ` (${browserTimeZone()})`}</time>;
}
