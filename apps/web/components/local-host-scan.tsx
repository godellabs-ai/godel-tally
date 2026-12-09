"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowRight, Laptop, LoaderCircle, ScanSearch } from "lucide-react";
import { cn } from "@/lib/utils";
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
  // What the scan that just finished found; what an earlier scan found is read back from the server.
  const [fresh, setFresh] = useState<{ records: number } | null>(null);
  // Nothing is shown as "not scanned" until the server has said whether it was.
  const [known, setKnown] = useState(false);
  useEffect(() => {
    let cancelled = false;
    void Promise.allSettled([
      getLocalHostSelfScan().then(data => { if (!cancelled) setStatus(data); }),
      getTallyConnectors().then(data => { if (!cancelled) { setComputers((data?.items ?? []).filter(item => item.connector_type === LOCAL_HOST_CONNECTOR_TYPE)); setCoverage(data?.local_host_coverage ?? []); } }),
      getLocalHostCredentials().then(data => { if (!cancelled) { setWatching(data); setLoadedAt(Date.now()); } }),
    ]).then(() => { if (!cancelled) setKnown(true); });
    return () => { cancelled = true; };
  }, [revision]);
  async function scan() {
    setPending(true); setError(null); setMessage(""); setGaps([]); setFresh(null);
    const result = await runLocalHostSelfScan();
    if (!result.ok) { setPending(false); setError(result.error); return; }
    setGaps(scanGaps(result.data.gaps));
    const watching = await startLocalHostWatching(result.data.source_id);
    setPending(false); setFresh({ records: result.data.records });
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

  // On the Start page: ready, scanning, then done. Done is also what a later visit shows.
  if (variant === "step") {
    const latest = [...computers].sort((x, y) => Date.parse(y.last_poll_at ?? "") - Date.parse(x.last_poll_at ?? ""))[0];
    const seen = latest?.last_poll_at ? Date.parse(latest.last_poll_at) : null;
    const live = Boolean(latest) && watching.some(w => w.source_id === latest.connector_instance_id) && seen !== null && loadedAt - seen < LOCAL_HOST_LIVE_MS;
    const missed = fresh ? gaps : scanGaps(coverage.find(row => row.connector_instance_id === latest?.connector_instance_id)?.collectors);
    const done = Boolean(fresh) || computers.length > 0;
    const found = fresh?.records ?? null;
    return <section aria-label="Scan this computer" aria-live="polite" aria-busy={pending || !known}
      className={cn("rounded-2xl border px-5 py-4 transition-colors duration-500", done && !pending ? "border-emerald-500/30 bg-gradient-to-r from-emerald-500/[0.09] via-card to-card" : "border-primary/25 bg-gradient-to-r from-primary/[0.08] via-card to-card")}>
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        {!known ? <div aria-hidden="true" className="flex animate-pulse items-center gap-4"><span className="size-11 rounded-full bg-muted"/><span className="space-y-2"><span className="block h-3.5 w-40 rounded bg-muted"/><span className="block h-3 w-72 max-w-full rounded bg-muted"/></span></div>
        : pending ? <Scanning/>
        : done ? <div className="flex min-w-0 items-center gap-4">
            <span className="relative grid size-11 shrink-0 place-items-center">
              {fresh ? <span aria-hidden="true" className="scan-done-ring absolute inset-0 rounded-full border-2 border-emerald-500"/> : null}
              <span className={cn("grid size-11 place-items-center rounded-full bg-emerald-500 text-white shadow-sm shadow-emerald-500/30", fresh && "scan-done-disc")}>
                <svg viewBox="0 0 24 24" className="size-6" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path className={fresh ? "scan-done-tick" : undefined} d="M5 12.5l4.5 4.5L19 7.5"/></svg>
              </span>
            </span>
            <div className={cn("min-w-0", fresh && "scan-rise")}>
              <h3 role="status" className="text-base font-bold tracking-tight">{fresh ? "Scan complete" : "This computer is scanned"}</h3>
              <p className="text-[13px] text-muted-foreground">
                {fresh ? (found ? `Found ${found} AI item${found === 1 ? "" : "s"} on this computer. See what they are in the Overview.` : "No AI found on this computer. Connect a source to see the AI your people use.")
                  : <>{latest?.friendly_name ?? "This computer"} · {live ? <span className="font-semibold text-pass">Live</span> : seen ? `last scanned ${relativeTime(seen, loadedAt || seen)}` : "scanned"}. Open the Overview to see what was found.</>}
              </p>
            </div>
          </div>
        : <div className="min-w-0">
            <h3 className="text-base font-bold tracking-tight">Scan this computer</h3>
            <p className="text-[13px] text-muted-foreground">Find the AI on this computer whenever you like. Nothing is scanned until you press the button.</p>
          </div>}
        {known && !pending ? <div className={cn("flex flex-wrap items-center gap-x-3 gap-y-2", fresh && "scan-rise")}>
          {done ? <Link href={fresh && found === 0 ? "/connectors" : "/"} className="inline-flex h-9 items-center gap-2 rounded-lg bg-primary px-3.5 text-sm font-semibold text-primary-foreground transition hover:brightness-110">{fresh && found === 0 ? "Connect a source" : "View results in Overview"}<ArrowRight aria-hidden="true" className="size-4"/></Link> : null}
          {done ? (selfScan ? <Button size="sm" variant="outline" onClick={() => void scan()}><Laptop className="size-4"/>Scan again</Button> : null) : scanButton}
          {privacy}
        </div> : null}
      </div>
      {error ? <p role="alert" className="mt-3 text-sm text-destructive">{error}</p> : null}
      {done && !pending && missed.length ? <div className="mt-3"><ScanGaps gaps={missed} os={fresh ? status?.os : coverage.find(row => row.connector_instance_id === latest?.connector_instance_id)?.os}/></div> : null}
    </section>;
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

/** The areas a scan covers, lit one after another while it works. It is only a sign of activity: the scan reports no progress. */
const AREAS = ["Browser use", "Apps and extensions", "Agents and models", "MCP servers"];
function Scanning() {
  const [index, setIndex] = useState(0);
  useEffect(() => { const timer = window.setInterval(() => setIndex(value => (value + 1) % AREAS.length), 900); return () => window.clearInterval(timer); }, []);
  return <div className="flex min-w-0 items-center gap-4">
    <span aria-hidden="true" className="relative grid size-12 shrink-0 place-items-center">
      <span className="scan-pulse absolute inset-0 rounded-full border-2 border-primary/50"/>
      <span className="scan-pulse late absolute inset-0 rounded-full border-2 border-primary/40"/>
      <span className="relative grid size-12 place-items-center overflow-hidden rounded-full bg-primary/10">
        <span className="scan-sweep absolute inset-0 rounded-full" style={{ background: "conic-gradient(from 0deg, transparent 0 65%, color-mix(in srgb, var(--primary) 60%, transparent))" }}/>
        <Laptop className="relative size-5 text-primary"/>
      </span>
    </span>
    <div className="min-w-0">
      <h3 role="status" className="text-base font-bold tracking-tight">Scanning this computer…</h3>
      <p className="text-[13px] text-muted-foreground">This takes a few seconds. Looking at:</p>
      <ul aria-hidden="true" className="mt-1.5 flex flex-wrap gap-1.5">
        {AREAS.map((area, position) => <li key={area} className={cn("inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium transition-colors duration-300", position === index ? "border-primary/40 bg-primary/10 text-primary" : "border-border text-muted-foreground")}>
          <span className="grid size-2 place-items-center">{position === index ? <span className="size-1.5 animate-pulse rounded-full bg-primary"/> : <span className="size-1 rounded-full bg-border"/>}</span>{area}
        </li>)}
      </ul>
    </div>
  </div>;
}
