"use client";
import { useEffect, useState } from "react";
import { ShieldAlert } from "lucide-react";
import { getTallyConnectors, type LocalHostCollector, type LocalHostCoverage } from "../lib/tally";

const PRIVACY_SETTINGS = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";
const BROWSERS: Record<string, string> = { chrome: "Chrome", edge: "Edge", brave: "Brave", arc: "Arc", opera: "Opera", vivaldi: "Vivaldi", chromium: "Chromium", firefox: "Firefox", safari: "Safari", comet: "Comet", dia: "Dia" };
const CLIENTS: Record<string, string> = { claude_desktop: "Claude Desktop", claude_code: "Claude Code", cursor: "Cursor", vscode: "VS Code", windsurf: "Windsurf", codex: "Codex", gemini_cli: "Gemini CLI", antigravity: "Antigravity", kiro: "Kiro", copilot_cli: "Copilot CLI", cline: "Cline" };
const KINDS: Record<string, string> = { installed_applications: "installed apps", extensions: "editor and browser extensions", processes: "running programs", model_servers: "local model servers", model_artifacts: "model folders" };

/** Collectors of a scan that did not read everything. */
export function scanGaps(collectors: LocalHostCollector[] | undefined): LocalHostCollector[] {
  return (collectors ?? []).filter(collector => collector.status !== "complete");
}

/** "Chrome history", "MCP settings in Claude Code", "running programs". */
export function gapLabel(gap: LocalHostCollector): string {
  if (gap.kind === "browser_history") return `${BROWSERS[gap.scope ?? ""] ?? gap.scope ?? "browser"} history`;
  if (gap.kind === "mcp_configs") return `MCP settings in ${CLIENTS[gap.scope ?? ""] ?? gap.scope ?? "an AI app"}`;
  if (gap.kind === "extensions" && (gap.scope === "editor" || gap.scope === "browser")) return `${gap.scope} extensions`;
  return KINDS[gap.kind] ?? gap.kind.replaceAll("_", " ");
}

function join(labels: string[]): string {
  return labels.length < 2 ? labels.join("") : `${labels.slice(0, -1).join(", ")} and ${labels[labels.length - 1]}`;
}

/** What a scan could not read, and how to let Tally read it. Renders nothing when nothing is missing. */
export function ScanGaps({ gaps, os, computer, className = "" }: { gaps: LocalHostCollector[]; os?: string; computer?: string; className?: string }) {
  if (gaps.length === 0) return null;
  const denied = gaps.filter(gap => gap.status === "access_denied");
  const other = gaps.filter(gap => gap.status !== "access_denied");
  const mac = os === "macos";
  return <div role="status" className={`rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs leading-relaxed ${className}`}>
    <p className="flex items-start gap-2 font-semibold text-foreground"><ShieldAlert className="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true"/>
      <span>{computer ? `${computer}: ` : ""}Tally could not read everything, so some AI may be missing.</span></p>
    {denied.length ? <p className="mt-1 text-muted-foreground">{mac ? "macOS did not allow" : "The system did not allow"} Tally to read {join(denied.map(gapLabel))}.</p> : null}
    {other.length ? <p className="mt-1 text-muted-foreground">Could not be read completely: {join(other.map(gapLabel))}.</p> : null}
    {denied.length ? mac
      ? <ol className="mt-2 list-decimal space-y-0.5 pl-5 text-muted-foreground">
          <li>Open System Settings → Privacy &amp; Security → <a className="text-primary underline underline-offset-2" href={PRIVACY_SETTINGS}>Full Disk Access</a>.</li>
          <li>Click <strong>+</strong>, press <kbd className="rounded border border-border px-1 font-mono">⌘⇧G</kbd>, enter <code className="rounded bg-muted px-1 font-mono">~/.godel-tally/app/tallyd</code> and turn it on.</li>
          <li>Restart Tally (<code className="rounded bg-muted px-1 font-mono">tallyd cli restart</code>), then scan again.</li>
          <li>Or scan from Terminal instead: <code className="rounded bg-muted px-1 font-mono">tallyd cli scan</code>.</li>
        </ol>
      : <p className="mt-1 text-muted-foreground">Scan from a terminal as the person who uses this computer: <code className="rounded bg-muted px-1 font-mono">tallyd cli scan</code>.</p>
      : null}
  </div>;
}

/** Overview notice for scanned computers whose latest scan missed something. */
export function ScanGapsNotice({ revision = 0 }: { revision?: number }) {
  const [coverage, setCoverage] = useState<Array<LocalHostCoverage & { name: string }>>([]);
  useEffect(() => {
    let cancelled = false;
    void getTallyConnectors().then(data => {
      if (cancelled) return;
      const names = new Map((data?.items ?? []).map(item => [item.connector_instance_id, item.friendly_name ?? item.display_name]));
      setCoverage((data?.local_host_coverage ?? []).filter(row => scanGaps(row.collectors).length > 0).map(row => ({ ...row, name: names.get(row.connector_instance_id) ?? "A scanned computer" })));
    }).catch(() => {});
    return () => { cancelled = true; };
  }, [revision]);
  if (coverage.length === 0) return null;
  return <div className="space-y-2">
    {coverage.map(row => <ScanGaps key={row.connector_instance_id} gaps={scanGaps(row.collectors)} os={row.os} computer={row.name}/>)}
  </div>;
}
