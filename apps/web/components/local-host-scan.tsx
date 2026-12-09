"use client";
import { useEffect, useState } from "react";
import { Laptop, LoaderCircle, ScanSearch } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { FeatureCard } from "./feature-card";
import { relativeTime } from "../lib/ai-inventory";
import { ScanGaps, scanGaps } from "./local-host-gaps";
import { getLocalHostCredentials, getLocalHostSelfScan, getTallyConnectors, LOCAL_HOST_CONNECTOR_TYPE, LOCAL_HOST_LIVE_MS, runLocalHostSelfScan, startLocalHostWatching, stopLocalHostScanning, type ConnectorState, type LocalHostCollector, type LocalHostCoverage, type LocalHostCredential, type LocalHostSelfScanStatus } from "../lib/tally";

const PRIVACY_URL = "https://github.com/godellabs-ai/godel-tally/blob/main/docs/local-host-privacy.md";

/** Finds AI on a computer without configuring a connector. Browser history is reduced on the
 * computer to AI products and active days; nothing else from it is sent. */
export function LocalHostScan({ variant = "row", isAdmin, onScanned }: { variant?: "row" | "card" | "step"; isAdmin: boolean; onScanned?: () => void }) {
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
  const scanButton = selfScan
    ? <Button size="sm" onClick={() => void scan()} disabled={pending}>{pending ? <LoaderCircle className="size-4 animate-spin" /> : <Laptop className="size-4" />}{pending ? "Scanning this computer…" : computers.length ? "Scan again" : "Scan this computer"}</Button>
    : <span className="text-xs text-muted-foreground">From a terminal: <code className="rounded bg-muted px-1.5 py-0.5 font-mono">tally scan</code></span>;
  const privacy = <a className="text-xs text-primary underline underline-offset-2" href={PRIVACY_URL} target="_blank" rel="noreferrer">What is read and sent</a>;
  const details = <>
    {computers.length ? <div className="space-y-1.5" aria-label="Scanned computers">
      <p className="text-xs font-medium">Scanned computers</p>
      <ul className="divide-y divide-border rounded-lg border border-border bg-card text-xs">
        {computers.map(computer => <ComputerRow key={computer.connector_instance_id} computer={computer} coverage={coverage.find(row => row.connector_instance_id === computer.connector_instance_id)} now={loadedAt} watching={watching.some(w => w.source_id === computer.connector_instance_id)}
          confirming={confirming === computer.connector_instance_id} onConfirm={() => setConfirming(computer.connector_instance_id)} onCancel={() => setConfirming(null)} onStop={() => void stop(computer.connector_instance_id)}/>)}
      </ul>
    </div> : null}
    {error ? <p role="alert" className="text-sm text-destructive">{error}</p> : null}
    {message ? <p role="status" className="text-sm text-emerald-700 dark:text-emerald-300">{message}</p> : null}
    {gaps.length && computers.length === 0 ? <ScanGaps gaps={gaps} os={status?.os}/> : null}
  </>;

  // On the Start page: just the button, and a line only if the scan failed.
  if (variant === "step") {
    return <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
      {scanButton}{privacy}
      {error ? <p role="alert" className="w-full text-sm text-destructive">{error}</p> : null}
    </div>;
  }
  if (variant === "card") {
    return <FeatureCard id="scan-this-computer" eyebrow="Start here" done={computers.length > 0}
      title="Scan your computer to see its AI"
      description={selfScan ? "Tally has not scanned anything on its own and only scans when you press the button. It takes a few seconds." : "Find the AI on a computer from its terminal. Nothing is scanned until you run it."}
      points={[
        "AI used in the browser over the last 90 days: which AI sites and on which days, nothing else from your history",
        "Installed AI apps, editor extensions and command-line tools",
        "Running agents and local models",
        "MCP servers set up in your tools",
      ]}
      actions={<>{scanButton}{privacy}</>}>
      {details}
    </FeatureCard>;
  }
  return <Card id="scan-this-computer" className="gap-0 p-0 scroll-mt-4" aria-label="Scan a computer">
    <div className="flex flex-wrap items-center gap-x-4 gap-y-3 px-4 py-3">
      <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-primary/10 text-primary"><ScanSearch className="size-4.5" /></span>
      <div className="min-w-0 flex-1 basis-72">
        <h2 className="text-sm font-semibold">Find AI on a computer</h2>
        <p className="text-xs leading-relaxed text-muted-foreground">Finds AI used in the browser (90 days), apps and extensions, running agents, local models and MCP servers. No connector or credentials needed. {privacy}</p>
      </div>
      {selfScan ? <div className="flex shrink-0 items-center gap-2">{scanButton}</div> : null}
    </div>
    {selfScan ? null : <div className="flex flex-wrap items-center gap-2 border-t border-border bg-muted/30 px-4 py-2.5 text-xs text-muted-foreground">Run this in a terminal on the computer to scan: <code className="rounded-md border border-border bg-card px-2 py-0.5 font-mono text-foreground">tally scan</code></div>}
    <div className="space-y-2 border-t border-border px-4 py-3 empty:hidden">{details}</div>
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
