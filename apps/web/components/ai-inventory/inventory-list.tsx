"use client";
import Link from "next/link";
import { AlertTriangle, Flag, Loader2, Bot, Boxes, ChevronLeft, ChevronRight, Cloud, Cpu, KeyRound, Laptop, Network, Plug, TerminalSquare } from "lucide-react";
import { Radar, SearchX } from "lucide-react";
import { EmptyState } from "@/components/ui/empty-state";
import { DecisionSource } from "@/components/ui/decision-source";
import { serviceLogo } from "../../lib/service-logos";
import { formatDateTime } from "../../lib/datetime";
import { relativeTime, reviewLabel, type InventoryItem, type InventoryPage } from "../../lib/ai-inventory";
import { Button } from "../ui/button";
import { estateReviewOptions, type EstateReviewAction } from "../../lib/estate";
import { reviewEstateRecord } from "../../lib/estate-review";
import { tallyFetch } from "../../lib/tally";
import type { InventoryDetail } from "../../lib/ai-inventory";
import { useState } from "react";
import { Switch } from "../ui/switch";

const surfaceIcons: Record<string, typeof Bot> = { device_app: Laptop, agent: TerminalSquare, network: Network, saas_app: Boxes, oauth_app: KeyRound, managed_agent: Bot, cloud_resource: Cloud, mcp: Plug, local_model: Cpu };
const activityTone = "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300";
const inventoryTone = "border-border bg-muted text-foreground";
const runningTone = "border-pass/40 bg-pass/10 text-pass";
const lifecycleTone: Record<string, string> = { no_longer_reported: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300", stale: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300", incomplete: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300", identification_changed: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300" };

/** Provider APIs are named "OpenAI API" etc.; their brand logo is the provider's. */
export const aiLogo = (name: string) => serviceLogo(name) ?? serviceLogo(name.replace(/ (API|application)$/i, ""));

export function AiMark({ name, surface, className = "size-9" }: { name: string; surface: string; className?: string }) {
  const logo = aiLogo(name);
  const Icon = surfaceIcons[surface] ?? Bot;
  return <span aria-hidden="true" className={`${className} flex shrink-0 items-center justify-center rounded-lg border border-border bg-card`}>
    {/* eslint-disable-next-line @next/next/no-img-element -- bundled static logos in a static export */}
    {logo ? <img src={logo} alt="" className="size-5 object-contain"/> : <Icon className="size-4 text-muted-foreground"/>}
  </span>;
}

/** Running is the one state that says the AI was live on the computer, so it stands out. */
export function StateBadge({ state, value, activity }: { state: string; value?: string; activity: boolean }) {
  const running = value === "running";
  return <span className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold ${running ? runningTone : activity ? activityTone : inventoryTone}`}>{running ? <span aria-hidden="true" className="size-1.5 rounded-full bg-pass"/> : null}{state}</span>;
}

const decisionTone: Record<string, string> = { sanctioned: "border-pass/40 bg-pass/10 text-pass", unsanctioned: "border-destructive/40 bg-destructive/10 text-destructive", authorization_queue: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300" };

/** Only items that take a decision carry one; neutral inventory shows nothing rather than "unsanctioned". */
export function DecisionBadge({ review }: { review: InventoryItem["review"] }) {
  const tone = review.status ? decisionTone[review.status] : undefined;
  return tone ? <span className={`inline-flex shrink-0 items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${tone}`}>{reviewLabel(review)}</span> : null;
}

export function LifecycleBadge({ lifecycle }: { lifecycle: InventoryItem["lifecycle"] }) {
  const tone = lifecycleTone[lifecycle.value];
  return tone ? <span className={`inline-flex shrink-0 items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${tone}`}>{lifecycle.label}</span> : null;
}

const cell = "px-4 py-3 align-middle";

/** Decide or flag one row without opening it, with the same switch the AI Registry uses. The item's records load when a control is pressed. */
function Decision({ item, windowDays, onDecided }: { item: InventoryItem; windowDays: number; onDecided: () => void }) {
  const [saving, setSaving] = useState<EstateReviewAction | null>(null), [error, setError] = useState("");
  // What was just saved, shown at once. It only counts while the server's row still says what it said before.
  const base = `${item.review.sanctioned}:${item.review.flagged}`;
  const [saved, setSaved] = useState<{ base: string; sanctioned?: boolean | null; flagged?: boolean } | null>(null);
  const live = saved?.base === base ? saved : null;
  const sanctioned = live && "sanctioned" in live ? live.sanctioned as boolean | null : item.review.sanctioned;
  const flagged = live && "flagged" in live ? Boolean(live.flagged) : item.review.flagged;
  async function apply(action: EstateReviewAction) {
    setSaving(action); setError("");
    try {
      const response = await tallyFetch(`/ai-inventory/${encodeURIComponent(item.key)}?window_days=${windowDays}`, { cache: "no-store" });
      if (!response.ok) throw new Error("Could not load this item. Try again.");
      const detail = await response.json() as InventoryDetail;
      const own = detail.records.filter(record => item.ai_ids.includes(record.id));
      const records = action === "flag" || action === "clear_flag" ? own : own.filter(record => estateReviewOptions(record).sanction);
      if (!records.length) throw new Error("Open the item to decide.");
      for (const record of records) await reviewEstateRecord(record, action);
      // A flagged item waits in the queue; deciding it is the review, so the flag is done with.
      const decided = action === "sanction" || action === "unsanction";
      if (decided && flagged) for (const record of records) await reviewEstateRecord(record, "clear_flag");
      setSaved(old => ({ ...(old?.base === base ? old : {}), base, ...(action === "flag" || action === "clear_flag" ? { flagged: action === "flag" } : { sanctioned: action === "sanction", ...(flagged ? { flagged: false } : {}) }) }));
      onDecided();
    } catch (cause) { setError(cause instanceof Error ? cause.message : "Could not save the decision."); }
    finally { setSaving(null); }
  }
  const flagging = saving === "flag" || saving === "clear_flag";
  return <div onClick={event => event.stopPropagation()}>
    <div className="flex items-center gap-3">
      <span className="flex w-9 shrink-0 justify-center">{item.review.decidable
        ? <Switch checked={sanctioned === true} disabled={saving !== null} onCheckedChange={value => void apply(value ? "sanction" : "unsanction")} aria-label={`${sanctioned === true ? "Unsanction" : "Sanction"} ${item.name}`}/>
        : null}</span>
      <span className={`inline-flex w-[8.5rem] shrink-0 items-center gap-1.5 text-xs font-semibold ${!item.review.decidable ? "font-normal text-muted-foreground" : flagged ? "text-amber-700 dark:text-amber-300" : sanctioned === true ? "text-pass" : sanctioned === false ? "text-destructive" : "text-amber-700 dark:text-amber-300"}`}
        title={item.review.decidable && flagged ? `Flagged for review, so it waits in Awaiting decision${sanctioned === null ? "" : ` (currently ${sanctioned ? "sanctioned" : "unsanctioned"})`}. Change the decision or remove the flag to clear it.` : undefined}>
        {saving === "sanction" || saving === "unsanction" ? <Loader2 aria-hidden="true" className="size-3 animate-spin"/> : item.review.decidable ? <span aria-hidden="true" className={`size-1.5 rounded-full ${flagged ? "bg-amber-500" : sanctioned === true ? "bg-pass" : sanctioned === false ? "bg-destructive" : "bg-amber-500"}`}/> : null}
        {!item.review.decidable ? "No decision applies" : flagged ? "Awaiting decision" : sanctioned === true ? "Sanctioned" : sanctioned === false ? "Unsanctioned" : "Awaiting decision"}
      </span>
      <button type="button" disabled={saving !== null} aria-pressed={flagged} onClick={() => void apply(flagged ? "clear_flag" : "flag")} title={flagged ? "Flagged for review. Click to remove the flag." : "Flag for review"} aria-label={flagged ? `Remove review flag from ${item.name}` : `Flag ${item.name} for review`}
        className={`grid size-7 shrink-0 place-items-center rounded-md border transition-colors disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-primary ${flagged ? "border-amber-500/60 bg-amber-500/15 text-amber-700 dark:text-amber-300" : "border-border text-muted-foreground hover:border-amber-500/50 hover:text-amber-700 dark:hover:text-amber-300"}`}>
        {flagging ? <Loader2 aria-hidden="true" className="size-3.5 animate-spin"/> : <Flag aria-hidden="true" className={`size-3.5 ${flagged ? "fill-current" : ""}`}/>}
      </button>
    </div>
    {item.review.decidable && sanctioned !== null && !flagged ? <p className="mt-0.5 pl-12"><DecisionSource source={live && "sanctioned" in live ? "you" : item.review.source}/></p> : null}
    {error ? <p role="alert" className="mt-1 text-right text-[11px] text-destructive">{error}</p> : null}
  </div>;
}

function Row({ item, onOpen, windowDays, onDecided }: { item: InventoryItem; onOpen: (key: string) => void; windowDays: number; onDecided: () => void }) {
  const identityUnknown = item.identity.summary.kind === "unknown" || item.identity.summary.kind === "expired";
  return <tr data-inventory-key={item.key} onClick={() => onOpen(item.key)} className="group cursor-pointer border-b border-border transition-colors last:border-b-0 hover:bg-muted/40">
    <td className={cell}>
      <div className="flex min-w-0 items-start gap-3">
        <AiMark name={item.name} surface={item.surface.value} className="size-10"/>
        <div className="min-w-0">
          <button type="button" onClick={event => { event.stopPropagation(); onOpen(item.key); }} className="block max-w-full truncate text-left text-sm font-semibold hover:text-primary focus-visible:outline-2 focus-visible:outline-primary" title={item.name}>{item.name}</button>
          <p className="mt-1 truncate text-xs text-muted-foreground" title={`${item.category.label} · ${item.location?.full ?? item.location?.display ?? "Location not reported"}`}>{item.category.label} · {item.location?.display ?? "Location not reported"}</p>
        </div>
      </div>
    </td>
    <td className={cell}>
      <div className="flex flex-wrap items-center gap-1.5" title={item.outcome ? `Action: ${item.outcome}` : undefined}><StateBadge state={item.state.label} value={item.state.value} activity={item.state.activity}/><LifecycleBadge lifecycle={item.lifecycle}/></div>
    </td>
    <td className={cell}>
      <p className={`truncate text-sm ${identityUnknown ? "text-muted-foreground" : "font-medium"}`} title={item.identity.summary.label}>{item.identity.summary.label}</p>
    </td>
    <td className={`${cell} whitespace-nowrap text-right text-xs text-muted-foreground`}>
      <time dateTime={new Date(item.last_activity).toISOString()} title={formatDateTime(item.last_activity)}>{relativeTime(item.last_activity)}</time>
    </td>
    <td className={cell}><Decision item={item} windowDays={windowDays} onDecided={onDecided}/></td>
  </tr>;
}

const heads = [["AI and where", "w-[28%]"], ["Status", "w-[20%]"], ["Associated identity", "w-[15%]"], ["Last evidence", "w-[10%] text-right"], ["Decision", "w-[27%]"]] as const;

export function InventoryList({ page, loading, error, filtered, pageNumber, pageSize, onOpen, onNext, onPrevious, onRetry, onClear, emptyAction, windowDays = 30, onDecided = () => {} }: {
  page?: InventoryPage; loading: boolean; error?: string; filtered: boolean; pageNumber: number; pageSize: number;
  onOpen: (key: string) => void; onNext?: () => void; onPrevious?: () => void; onRetry: () => void; onClear: () => void; emptyAction?: React.ReactNode; windowDays?: number; onDecided?: () => void;
}) {
  const start = (pageNumber - 1) * pageSize;
  const rows = page?.items.length ?? 0;
  return <section aria-label="AI inventory" aria-busy={loading} className="min-w-0 overflow-hidden rounded-xl border border-border bg-card">
    {error ? <div role="alert" className="flex flex-wrap items-center gap-3 p-6 text-sm text-destructive"><AlertTriangle className="size-4"/>{error}<Button size="xs" variant="outline" onClick={onRetry}>Retry</Button></div>
      : page && !rows ? (filtered
          ? <EmptyState variant="inline" icon={SearchX} title="No AI matches these filters" description="Try removing a filter or widening your search." action={<Button size="sm" variant="outline" onClick={onClear}>Clear filters</Button>} />
          : <EmptyState variant="inline" icon={Radar} title="No AI evidence from connected sources yet" description={<>This reflects what connected sources report, not proof that no AI is present. Connect a source to start building your AI estate.</>} action={<>{emptyAction}<Button asChild size="sm"><Link href="/connectors">Manage sources</Link></Button></>} />)
      : <div className="overflow-x-auto"><table className={`w-full min-w-[960px] table-fixed text-sm ${loading ? "opacity-60 transition-opacity" : ""}`}>
        <caption className="sr-only">AI items</caption>
        <thead className="border-b border-border bg-muted/40 text-left text-[11px] font-semibold uppercase tracking-wide text-muted-foreground"><tr>
          {heads.map(([label, width]) => <th key={label} scope="col" className={`px-4 py-2.5 font-semibold ${width}`}>{label}</th>)}
        </tr></thead>
        <tbody>{page ? page.items.map(item => <Row key={item.key} item={item} onOpen={onOpen} windowDays={windowDays} onDecided={onDecided}/>) : Array.from({ length: 6 }, (_, index) => <tr key={index} aria-hidden="true" className="border-b border-border last:border-b-0"><td colSpan={5} className="h-[60px] animate-pulse bg-muted/20"/></tr>)}</tbody>
      </table></div>}
    {page && rows ? <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-5 py-3 text-xs text-muted-foreground">
      <p role="status">Showing {start + 1}–{start + rows} of {page.total} AI {page.total === 1 ? "item" : "items"}</p>
      <div className="flex items-center gap-1">
        <Button size="xs" variant="outline" disabled={!onPrevious || loading} onClick={onPrevious} aria-label="Previous page"><ChevronLeft/>Previous</Button>
        <Button size="xs" variant="outline" disabled={!onNext || loading} onClick={onNext} aria-label="Next page">Next<ChevronRight/></Button>
      </div>
    </div> : null}
  </section>;
}
