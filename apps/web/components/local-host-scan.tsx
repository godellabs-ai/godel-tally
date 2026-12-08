"use client";
import { useEffect, useRef, useState } from "react";
import { Laptop, LoaderCircle, ScanSearch } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { relativeTime } from "../lib/ai-inventory";
import { ScanGaps, scanGaps } from "./local-host-gaps";
import { getLocalHostCredentials, getLocalHostSelfScan, getTallyConnectors, LOCAL_HOST_CONNECTOR_TYPE, LOCAL_HOST_LIVE_MS, runLocalHostSelfScan, startLocalHostWatching, stopLocalHostScanning, type ConnectorState, type LocalHostCollector, type LocalHostCoverage, type LocalHostCredential, type LocalHostSelfScanStatus } from "../lib/tally";

const PRIVACY_URL = "https://github.com/godellabs-ai/godel-tally/blob/main/docs/local-host-privacy.md";

/** Finds AI on a computer without configuring a connector. Browser history is reduced on the
 * computer to AI products and active days; nothing else from it is sent. */
export function LocalHostScan({ empty = false, isAdmin, onScanned }: { empty?: boolean; isAdmin: boolean; onScanned?: () => void }) {
  const [status, setStatus] = useState<LocalHostSelfScanStatus | null>(null);
  const [computers, setComputers] = useState<ConnectorState[]>([]);
  const [coverage, setCoverage] = useState<LocalHostCoverage[]>([]);
  const [gaps, setGaps] = useState<LocalHostCollector[]>([]);
  const [watching, setWatching] = useState<LocalHostCredential[]>([]);
  const [confirming, setConfirming] = useState<string | null>(null);
  const [loadedAt, setLoadedAt] = useState(0);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState("");
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    let cancelled = false;
    void getLocalHostSelfScan().then(data => { if (!cancelled) setStatus(data); });
    void getTallyConnectors().then(data => { if (!cancelled) { setComputers((data?.items ?? []).filter(item => item.connector_type === LOCAL_HOST_CONNECTOR_TYPE)); setCoverage(data?.local_host_coverage ?? []); } });
    void getLocalHostCredentials().then(data => { if (!cancelled) { setWatching(data); setLoadedAt(Date.now()); } });
    return () => { cancelled = true; };
  }, [revision]);
  async function scan() {
    setPending(true); setError(null); setMessage(""); setGaps([]);
    const result = await runLocalHostSelfScan(); setPending(false);
    if (!result.ok) { setError(result.error); return; }
    setGaps(scanGaps(result.data.gaps));
    const watching = await startLocalHostWatching(result.data.source_id);
    const missed = scanGaps(result.data.gaps).length > 0;
    setMessage(`${result.data.records ? `Found ${result.data.records} AI item${result.data.records === 1 ? "" : "s"} on this computer.` : "No AI found on this computer for this account. Connect a source in Connectors to see the AI your people use elsewhere."}${missed ? " Some things could not be read; see the notice for this computer." : ""}${watching ? " Tally keeps watching it for changes every minute." : ""}`);
    setRevision(value => value + 1); onScanned?.();
  }
  async function stop(sourceId: string) {
    setError(null); setMessage("");
    const result = await stopLocalHostScanning(sourceId); setConfirming(null);
    if (!result.ok) { setError(result.error); return; }
    setMessage("Scanning stopped. The computer's watcher stops at its next check; what it found stays until you delete it in Connectors.");
    setRevision(value => value + 1);
  }
  const selfScan = isAdmin && status?.available;
  // On an empty Overview, scan this computer without being asked, once per browser tab, so there is
  // something to show. A computer that has already been scanned is left alone.
  const autoTried = useRef(false);
  useEffect(() => {
    if (!empty || !selfScan || loadedAt === 0 || computers.length > 0 || pending || autoTried.current) return;
    autoTried.current = true;
    try { if (window.sessionStorage.getItem("tally-auto-scan")) return; window.sessionStorage.setItem("tally-auto-scan", "1"); } catch { /* scan once per visit anyway */ }
    // Start on the next tick: the scan sets state, which an effect must not do synchronously.
    window.setTimeout(() => void scan(), 0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [empty, selfScan, loadedAt, computers.length, pending]);
  return <Card id="scan-this-computer" className={`gap-0 p-0 scroll-mt-4 ${empty ? "border-primary/25" : ""}`} aria-label="Scan a computer">
    <div className="flex flex-wrap items-center gap-x-4 gap-y-3 px-4 py-3">
      <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-primary/10 text-primary"><ScanSearch className="size-4.5" /></span>
      <div className="min-w-0 flex-1 basis-72">
        <h2 className="text-sm font-semibold">{empty ? (selfScan ? "Finding AI on this computer" : "See the AI on your own computer in seconds") : "Find AI on a computer"}</h2>
        <p className="text-xs leading-relaxed text-muted-foreground">{empty && selfScan ? "Tally scans this computer automatically the first time, so there is something to see. " : ""}Finds AI used in the browser (90 days), apps and extensions, running agents, local models and MCP servers. No connector or credentials needed. <a className="text-primary underline underline-offset-2" href={PRIVACY_URL} target="_blank" rel="noreferrer">What is read and sent</a></p>
      </div>
      <div className="flex shrink-0 items-center gap-2">
        {selfScan ? <Button size="sm" onClick={() => void scan()} disabled={pending}>{pending ? <LoaderCircle className="size-3.5 animate-spin" /> : <Laptop className="size-3.5" />}{pending ? "Scanning this computer…" : "Scan this computer"}</Button> : <span className="text-xs text-muted-foreground">From a terminal: <code className="rounded bg-muted px-1.5 py-0.5 font-mono">tally scan</code></span>}
      </div>
    </div>
    <div className="space-y-2 border-t border-border px-4 py-3 empty:hidden">
    {computers.length ? <div className="mt-4 space-y-1.5" aria-label="Scanned computers">
      <p className="text-xs font-medium">Scanned computers</p>
      <ul className="divide-y divide-border rounded-lg border border-border bg-card text-xs">
        {computers.map(computer => <ComputerRow key={computer.connector_instance_id} computer={computer} coverage={coverage.find(row => row.connector_instance_id === computer.connector_instance_id)} now={loadedAt} watching={watching.some(w => w.source_id === computer.connector_instance_id)}
          confirming={confirming === computer.connector_instance_id} onConfirm={() => setConfirming(computer.connector_instance_id)} onCancel={() => setConfirming(null)} onStop={() => void stop(computer.connector_instance_id)}/>)}
      </ul>
    </div> : null}
    {error ? <p role="alert" className="mt-3 text-sm text-destructive">{error}</p> : null}
    {message ? <p role="status" className="mt-3 text-sm text-emerald-700 dark:text-emerald-300">{message}</p> : null}
    {gaps.length && computers.length === 0 ? <ScanGaps className="mt-3" gaps={gaps} os={status?.os}/> : null}
    </div>
  </Card>;
}

/** Live while the computer's watcher checks in; otherwise when it was last heard from. */
function ComputerRow({ computer, coverage, now, watching, confirming, onConfirm, onCancel, onStop }: {
  computer: ConnectorState; coverage?: LocalHostCoverage; now: number; watching: boolean; confirming: boolean; onConfirm: () => void; onCancel: () => void; onStop: () => void;
}) {
  const gaps = scanGaps(coverage?.collectors);
  const seen = computer.last_poll_at ? Date.parse(computer.last_poll_at) : null;
  const live = watching && seen !== null && now - seen < LOCAL_HOST_LIVE_MS;
  return <li className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
    <span className="flex items-center gap-2 font-medium"><Laptop className="size-3.5 text-muted-foreground" />{computer.friendly_name ?? "Computer"}</span>
    <span className="flex flex-wrap items-center gap-2 text-muted-foreground">
      {live ? <span className="inline-flex items-center gap-1 rounded-full border border-pass/40 bg-pass/10 px-2 py-0.5 text-[11px] font-semibold text-pass"><span aria-hidden="true" className="size-1.5 rounded-full bg-pass"/>Live</span>
        : <span>{seen ? `Last seen ${relativeTime(seen, now || seen)}` : "Not scanned yet"}{watching ? "" : " · not watching"}</span>}
      {watching && !confirming ? <Button size="xs" variant="outline" onClick={onConfirm}>Stop scanning</Button> : null}
      {confirming ? <span className="inline-flex items-center gap-1.5"><span className="text-foreground">Stop scanning this computer?</span><Button size="xs" variant="destructive" onClick={onStop}>Stop</Button><Button size="xs" variant="ghost" onClick={onCancel}>Cancel</Button></span> : null}
    </span>
    {gaps.length ? <ScanGaps className="basis-full" gaps={gaps} os={coverage?.os}/> : null}
  </li>;
}
