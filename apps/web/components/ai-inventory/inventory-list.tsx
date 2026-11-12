"use client";
import Link from "next/link";
import { AlertTriangle, Bot, Boxes, ChevronLeft, ChevronRight, Cloud, Cpu, KeyRound, Laptop, Network, Plug, TerminalSquare } from "lucide-react";
import { serviceLogo } from "../../lib/service-logos";
import { formatDateTime } from "../../lib/datetime";
import { relativeTime, reviewLabel, type InventoryItem, type InventoryPage } from "../../lib/ai-inventory";
import { Button } from "../ui/button";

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

function Row({ item, onOpen }: { item: InventoryItem; onOpen: (key: string) => void }) {
  const identityUnknown = item.identity.summary.kind === "unknown" || item.identity.summary.kind === "expired";
  return <li data-inventory-key={item.key} onClick={() => onOpen(item.key)} className="group grid cursor-pointer gap-3 border-b border-border px-4 py-3 last:border-b-0 hover:bg-muted/40 md:grid-cols-[minmax(0,1.25fr)_minmax(0,1.5fr)_minmax(0,1fr)_6.5rem] md:items-start">
    <div className="flex min-w-0 items-start gap-3">
      <AiMark name={item.name} surface={item.surface.value}/>
      <div className="min-w-0">
        <button type="button" onClick={event => { event.stopPropagation(); onOpen(item.key); }} className="block max-w-full truncate text-left text-sm font-semibold hover:text-primary focus-visible:outline-2 focus-visible:outline-primary" title={item.name}>{item.name}</button>
        <p className="mt-0.5 truncate text-xs text-muted-foreground" title={`${item.surface.label} · ${item.location?.display ?? "Location not reported"}`}>{item.surface.label} · {item.location?.display ?? "Location not reported"}</p>
      </div>
    </div>
    <div className="min-w-0">
      <p className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground md:hidden">Evidence</p>
      <div className="flex flex-wrap items-center gap-1.5"><StateBadge state={item.state.label} value={item.state.value} activity={item.state.activity}/><LifecycleBadge lifecycle={item.lifecycle}/><DecisionBadge review={item.review}/>{item.outcome ? <span className="text-[11px] font-medium text-muted-foreground">Action: {item.outcome}</span> : null}</div>
      <p className="mt-1 text-xs leading-relaxed text-muted-foreground line-clamp-2">{item.state.summary}<span className="block truncate" title={item.sources.map(source => source.name).join(", ")}>Reported by {item.sources.map(source => source.name).join(", ") || "an unnamed source"}</span></p>
    </div>
    <div className="min-w-0">
      <p className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground md:hidden">Associated identity</p>
      <p className={`truncate text-sm ${identityUnknown ? "text-muted-foreground" : "font-medium"}`} title={item.identity.summary.label}>{item.identity.summary.label}</p>
      <p className="mt-0.5 text-xs leading-relaxed text-muted-foreground line-clamp-2">{item.identity.summary.detail}</p>
    </div>
    <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground md:block md:text-right">
      <span className="md:hidden">Last evidence</span>
      <time dateTime={new Date(item.last_activity).toISOString()} title={formatDateTime(item.last_activity)}>{relativeTime(item.last_activity)}</time>
    </div>
  </li>;
}

export function InventoryList({ page, loading, error, filtered, pageNumber, pageSize, onOpen, onNext, onPrevious, onRetry, onClear, emptyAction }: {
  page?: InventoryPage; loading: boolean; error?: string; filtered: boolean; pageNumber: number; pageSize: number;
  onOpen: (key: string) => void; onNext?: () => void; onPrevious?: () => void; onRetry: () => void; onClear: () => void; emptyAction?: React.ReactNode;
}) {
  const start = (pageNumber - 1) * pageSize;
  return <section aria-label="AI inventory" aria-busy={loading} className="min-w-0 overflow-hidden rounded-xl border border-border bg-card">
    <div aria-hidden="true" className="hidden grid-cols-[minmax(0,1.25fr)_minmax(0,1.5fr)_minmax(0,1fr)_6.5rem] gap-3 border-b border-border bg-muted/40 px-4 py-2 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground md:grid">
      <span>AI and where</span><span>Evidence</span><span>Associated identity</span><span className="text-right">Last evidence</span>
    </div>
    {error ? <div role="alert" className="flex flex-wrap items-center gap-3 p-6 text-sm text-destructive"><AlertTriangle className="size-4"/>{error}<Button size="xs" variant="outline" onClick={onRetry}>Retry</Button></div>
      : !page ? <ul aria-label="Loading AI inventory">{Array.from({ length: 6 }, (_, index) => <li key={index} className="h-[68px] animate-pulse border-b border-border bg-muted/20 last:border-b-0"/>)}</ul>
      : page.items.length ? <ul aria-label="AI items" className={loading ? "opacity-60 transition-opacity" : undefined}>{page.items.map(item => <Row key={item.key} item={item} onOpen={onOpen}/>)}</ul>
      : <div role="status" className="space-y-3 p-10 text-center text-sm text-muted-foreground">
          {filtered ? <><p>No AI matches these filters.</p><Button size="xs" variant="outline" onClick={onClear}>Clear filters</Button></>
            : <><p className="font-medium text-foreground">No AI evidence from connected sources yet.</p><p>This reflects what connected sources report, not proof that no AI is present. <Link href="/connectors" className="font-medium text-primary hover:underline">Manage sources</Link></p>{emptyAction}</>}
        </div>}
    {page && page.items.length ? <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-2.5 text-xs text-muted-foreground">
      <p role="status">Showing {start + 1}–{start + page.items.length} of {page.total} AI {page.total === 1 ? "item" : "items"}</p>
      <div className="flex items-center gap-1">
        <Button size="xs" variant="outline" disabled={!onPrevious || loading} onClick={onPrevious} aria-label="Previous page"><ChevronLeft/>Previous</Button>
        <Button size="xs" variant="outline" disabled={!onNext || loading} onClick={onNext} aria-label="Next page">Next<ChevronRight/></Button>
      </div>
    </div> : null}
  </section>;
}
