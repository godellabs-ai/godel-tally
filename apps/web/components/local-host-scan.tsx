"use client";
import { useEffect, useState } from "react";
import { Check, Copy, Laptop, LoaderCircle, ScanSearch, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { getLocalHostSelfScan, getTallyConnectors, LOCAL_HOST_CONNECTOR_TYPE, runLocalHostSelfScan, type ConnectorState, type LocalHostSelfScanStatus } from "../lib/tally";

const PRIVACY_URL = "https://github.com/godellabs-ai/godel-tally/blob/main/docs/local-host-privacy.md";

/** Finds AI on a computer without configuring a connector. Browser history is reduced on the
 * computer to AI products and active days; nothing else from it is sent. */
export function LocalHostScan({ empty = false, isAdmin, onScanned }: { empty?: boolean; isAdmin: boolean; onScanned?: () => void }) {
  const [status, setStatus] = useState<LocalHostSelfScanStatus | null>(null);
  const [computers, setComputers] = useState<ConnectorState[]>([]);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState("");
  const [copied, setCopied] = useState(false);
  const [revision, setRevision] = useState(0);
  const origin = typeof window === "undefined" ? "https://your-tally" : window.location.origin;
  const commands = `tallyd cli --url ${origin} login --email you@example.com\ntallyd cli --url ${origin} scan`;
  useEffect(() => {
    let cancelled = false;
    void getLocalHostSelfScan().then(data => { if (!cancelled) setStatus(data); });
    void getTallyConnectors().then(data => { if (!cancelled) setComputers((data?.items ?? []).filter(item => item.connector_type === LOCAL_HOST_CONNECTOR_TYPE)); });
    return () => { cancelled = true; };
  }, [revision]);
  async function scan() {
    setPending(true); setError(null); setMessage("");
    const result = await runLocalHostSelfScan(); setPending(false);
    if (!result.ok) { setError(result.error); return; }
    setMessage(result.data.records ? `Found ${result.data.records} AI item${result.data.records === 1 ? "" : "s"} on this computer, including ${result.data.browser_products} used in the browser.` : "No AI found on this computer for this account.");
    setRevision(value => value + 1); onScanned?.();
  }
  async function copy() {
    try { await navigator.clipboard.writeText(commands); setCopied(true); window.setTimeout(() => setCopied(false), 1500); } catch { /* the commands stay visible */ }
  }
  const selfScan = isAdmin && status?.available;
  return <Card className={`gap-0 p-5 ${empty ? "border-primary/25 bg-primary/5 sm:p-8" : ""}`} aria-label="Scan a computer">
    <div className="flex flex-col gap-5 lg:flex-row lg:items-start lg:justify-between">
      <div className="max-w-2xl space-y-2">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-primary"><ScanSearch className="size-4" />Scan a computer</div>
        <h2 className="text-lg font-semibold">{empty ? "See the AI on your own computer in seconds" : "Find AI on a computer"}</h2>
        <p className="text-sm leading-relaxed text-muted-foreground">Tally looks for AI used in the browser over the last 90 days, AI apps and editor extensions, running AI agents, local models, and configured MCP servers. No connector or credentials are needed.</p>
        <p className="flex items-start gap-1.5 text-xs leading-relaxed text-muted-foreground"><ShieldCheck className="mt-0.5 size-3.5 shrink-0 text-emerald-600" />Browser history is reduced on the computer to AI products and the days they were used. No URLs, page titles, visit times or other sites leave it. <a className="text-primary underline-offset-2 hover:underline" href={PRIVACY_URL} target="_blank" rel="noreferrer">What is read and sent</a></p>
      </div>
      {selfScan ? <div className="flex shrink-0 flex-col items-start gap-1.5">
        <Button onClick={() => void scan()} disabled={pending}>{pending ? <LoaderCircle className="size-4 animate-spin" /> : <Laptop className="size-4" />}{pending ? "Scanning this computer…" : "Scan this computer"}</Button>
        <span className="max-w-56 text-[11px] leading-snug text-muted-foreground">Scans the computer Tally runs on, for the account it runs as.</span>
      </div> : null}
    </div>
    <div className="mt-4 space-y-1.5">
      <p className="text-xs font-medium">{selfScan ? "Scan another computer (macOS or Linux)" : "Run on the computer you want to scan (macOS or Linux)"}</p>
      <div className="relative rounded-lg border border-border bg-muted/50 p-3 pr-12 font-mono text-xs leading-relaxed">
        <pre className="whitespace-pre-wrap break-all">{commands}</pre>
        <button type="button" aria-label="Copy commands" onClick={() => void copy()} className="absolute right-2 top-2 rounded-md p-1.5 text-muted-foreground hover:bg-background hover:text-foreground">{copied ? <Check className="size-4 text-emerald-600" /> : <Copy className="size-4" />}</button>
      </div>
      <p className="text-[11px] text-muted-foreground">It asks once before reading anything. Add <code>--dry-run</code> to see exactly what would be sent.</p>
    </div>
    {computers.length ? <div className="mt-4 space-y-1.5" aria-label="Scanned computers">
      <p className="text-xs font-medium">Scanned computers</p>
      <ul className="divide-y divide-border rounded-lg border border-border bg-card text-xs">
        {computers.map(computer => <li key={computer.connector_instance_id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
          <span className="flex items-center gap-2 font-medium"><Laptop className="size-3.5 text-muted-foreground" />{computer.friendly_name ?? "Computer"}</span>
          <span className="text-muted-foreground">{computer.last_success_at ? `Last scan ${new Date(computer.last_success_at).toLocaleString()}` : "Not scanned yet"}</span>
        </li>)}
      </ul>
    </div> : null}
    {error ? <p role="alert" className="mt-3 text-sm text-destructive">{error}</p> : null}
    {message ? <p role="status" className="mt-3 text-sm text-emerald-700 dark:text-emerald-300">{message}</p> : null}
  </Card>;
}
