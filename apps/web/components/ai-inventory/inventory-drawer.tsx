"use client";
import { useState, type ReactNode } from "react";
import { ExternalLink, Flag, Loader2 } from "lucide-react";
import { Drawer, DrawerContent, DrawerDescription, DrawerTitle } from "../ui/drawer";
import { Button } from "../ui/button";
import { TocRail, useSectionSpy, type TocSection } from "../ui/toc-rail";
import { formatDateTime } from "../../lib/datetime";
import { mcpEvidenceLabel } from "../../lib/mcp";
import { eventLabel } from "../../lib/event-stream";
import { entityKind, estateReviewOptions, type EstateRecord, type EstateReviewAction } from "../../lib/estate";
import { reviewEstateRecord } from "../../lib/estate-review";
import { DecisionSource } from "@/components/ui/decision-source";
import { reviewLabel, type InventoryDetail, type InventoryItem } from "../../lib/ai-inventory";
import { IdentityList } from "./identity-list";
import { OAuthDetails } from "../oauth-details";
import { SaasInventoryDetails } from "../saas-inventory-details";
import { SoftwareDetails } from "../estate-record-table";
import { AiMark, LifecycleBadge, StateBadge } from "./inventory-list";
import { DecisionToggle, decisionOf } from "./decision-toggle";

function Section({ id, title, children, open = true }: { id: string; title: string; children: ReactNode; open?: boolean }) {
  return <details data-sec={id} open={open} className="group border-t border-border px-5 py-4">
    <summary className="cursor-pointer list-none text-sm font-semibold outline-primary [&::-webkit-details-marker]:hidden"><span className="mr-1 inline-block text-muted-foreground transition-transform group-open:rotate-90" aria-hidden="true">›</span>{title}</summary>
    <div className="mt-3 space-y-3 text-sm">{children}</div>
  </details>;
}

const time = (value: number | string | null | undefined) => value ? <time dateTime={new Date(value).toISOString()}>{formatDateTime(value)}</time> : "Not available";

/** Which authority owns a decision, so provider, model, MCP and resource reviews are not conflated. */
function authority(record: EstateRecord) {
  const kind = record.detail.kind;
  if (kind === "mcp_server" || kind === "mcp_tool") return `MCP ${kind === "mcp_tool" ? "tool" : "server"} decision in the MCP registry.`;
  if (record.registry_id) return `${kind === "model" ? "Model" : "Provider"} decision in the AI registry; it applies wherever this ${kind === "model" ? "model" : "provider"} is observed.`;
  if (record.decision_managed) return "A host registry owns this decision. You can still flag it for review.";
  return estateReviewOptions(record).sanction ? "Review decision for this discovered resource only." : "Neutral inventory: no sanction decision applies here. You can flag it for review.";
}

/** What was running on the computer leads; installed apps and files on disk follow, never as running. */
function RelatedAtLocation({ items, location, onOpen }: { items: InventoryDetail["related_items"]; location?: string; onOpen: (key: string) => void }) {
  const running = items.filter(related => related.state_value === "running");
  const rest = items.filter(related => related.state_value !== "running");
  const list = (entries: typeof items) => <ul className="space-y-1">{entries.map(related => <li key={related.key}><button type="button" className="text-left text-primary hover:underline" onClick={() => onOpen(related.key)}>{related.name}</button> <span className="text-xs text-muted-foreground">· {related.surface} · {related.state}{related.same_product ? " · same product, not proven the same installation" : ""}</span></li>)}</ul>;
  return <div className="space-y-3">
    {running.length ? <div><p className="mb-2 text-xs font-semibold text-pass">Running at {location}</p>{list(running)}</div> : null}
    {rest.length ? <div><p className="mb-2 text-xs font-semibold text-muted-foreground">Other AI at {location}</p>{list(rest)}</div> : null}
  </div>;
}

/** One record's decision as a three-way selector, its current status, and the flag toggle. */
function Review({ record, onChanged }: { record: EstateRecord; onChanged: () => void }) {
  const [saving, setSaving] = useState<EstateReviewAction | null>(null), [error, setError] = useState("");
  const options = estateReviewOptions(record);
  const flagIcon = saving === "flag" || saving === "clear_flag" ? <Loader2 aria-hidden="true" className="animate-spin"/> : <Flag aria-hidden="true"/>;
  const flagTone = (on: boolean) => on ? "border-amber-500/60 bg-amber-500/15 text-amber-700 hover:bg-amber-500/25 dark:text-amber-300" : "border-amber-500/40 text-amber-700 hover:bg-amber-500/10 dark:text-amber-300";
  async function run(action: EstateReviewAction) {
    setSaving(action); setError("");
    try {
      await reviewEstateRecord(record, action);
      // A flagged item waits in the queue; deciding it is the review, so the flag is done with.
      if (record.flagged && (action === "sanction" || action === "unsanction")) await reviewEstateRecord(record, "clear_flag");
      onChanged();
    }
    catch (cause) { setError(cause instanceof Error ? cause.message : "Could not save the review decision."); }
    finally { setSaving(null); }
  }
  return <div className="space-y-3">
    <p className="text-xs text-muted-foreground">{authority(record)}</p>
    {options.sanction ? <>
      <DecisionToggle current={decisionOf(record.sanctioned)} saving={saving} canClear={options.clear} onSelect={action => void run(action)} name={record.detail.name}/>
      <div className="flex items-center gap-2 border-t border-border pt-3">
        <span className="text-xs text-muted-foreground">Current status</span>
        <span className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-semibold ${record.sanctioned === true ? "bg-pass/15 text-pass" : record.sanctioned === false ? "bg-destructive/15 text-destructive" : "bg-muted text-muted-foreground"}`}><span aria-hidden="true" className={`size-[7px] rounded-full ${record.sanctioned === true ? "bg-pass" : record.sanctioned === false ? "bg-destructive" : "bg-muted-foreground"}`}/>{record.sanctioned === true ? "Sanctioned" : record.sanctioned === false ? "Unsanctioned" : "Undecided"}</span>
      </div>
    </> : null}
    {record.flagged && options.sanction ? <p className="text-xs text-amber-700 dark:text-amber-300">Flagged for review: it waits in Awaiting decision until you change the decision or remove the flag.</p> : null}
    <Button type="button" size="xs" variant="outline" disabled={saving !== null} aria-pressed={Boolean(record.flagged)} onClick={() => void run(record.flagged ? "clear_flag" : "flag")} className={flagTone(Boolean(record.flagged))}>{flagIcon}{record.flagged ? "Flagged for review · remove" : "Flag for review"}</Button>
    {error ? <p role="alert" className="text-xs text-destructive">{error}</p> : null}
  </div>;
}

export function InventoryDrawer({ itemKey, detail, preview, loading, error, onClose, onOpen, onEvent, onChanged, returnFocus }: {
  itemKey: string | null; detail?: InventoryDetail; loading: boolean; error?: string;
  /** The row as the list already has it, shown while the detail loads. */
  preview?: InventoryItem;
  onClose: () => void; onOpen: (key: string) => void; onEvent: (observationId: string) => void; onChanged: () => void;
  /** Returns focus to whatever opened the drawer; the drawer has no Radix trigger of its own. */
  returnFocus: () => void;
}) {
  const item = detail?.item ?? (preview?.key === itemKey ? preview : undefined);
  const primary = detail?.records.find(record => record.id === item?.ai_ids[0]);
  const reviewable = detail?.records.filter(record => item?.ai_ids.includes(record.id) || ["provider", "model", "mcp_tool"].includes(record.detail.kind)) ?? [];
  const hasRelated = Boolean(detail && (detail.related_items.length || item?.related_count));
  const sections: TocSection[] = item ? [{ id: "overview", title: "Overview" }, ...(detail ? [
    { id: "review", title: "Decision" }, { id: "evidence", title: "Evidence" }, { id: "identities", title: "Identities" }, { id: "timeline", title: "Timeline" }, { id: "creator", title: "Created by" },
    ...(hasRelated ? [{ id: "related", title: "Related" }] : []), { id: "technical", title: "Technical" },
  ] : [])] : [];
  const { scroller, active: activeSection, pad, go, scrollProps } = useSectionSpy(sections.map(section => section.id));
  return <Drawer open={Boolean(itemKey)} onOpenChange={open => { if (!open) onClose(); }}>
    <DrawerContent showTOC aria-describedby={undefined} onCloseAutoFocus={event => { event.preventDefault(); returnFocus(); }}>
      {!item ? <div className="p-6 pr-12">
        <DrawerTitle>{error ? "AI item unavailable" : "Loading AI item…"}</DrawerTitle>
        {error ? <p role="alert" className="mt-3 text-sm text-destructive">{error}</p> : <p role="status" className="mt-3 text-sm text-muted-foreground">{loading ? "Loading evidence and identity context…" : null}</p>}
      </div> : <div className="flex min-h-0 flex-1">
      <div ref={scroller} {...scrollProps} className="relative min-w-0 flex-1 overflow-y-auto">
        <header data-sec="overview" className="space-y-3 px-5 py-4 pr-12">
          <div className="flex min-w-0 items-start gap-3"><AiMark name={item.name} surface={item.surface.value} className="size-10"/>
            <div className="min-w-0"><DrawerTitle>{item.name}</DrawerTitle><DrawerDescription>{item.category.label} · {item.location?.display ?? "Location not reported"}</DrawerDescription></div>
          </div>
          <div className="flex flex-wrap gap-1.5"><StateBadge state={item.state.label} value={item.state.value} activity={item.state.activity}/><LifecycleBadge lifecycle={item.lifecycle}/><span className="inline-flex items-center rounded-full border border-border px-2 py-0.5 text-[11px] font-semibold text-muted-foreground">{reviewLabel(item.review)}{item.review.flagged ? " · Flagged" : ""}</span>{item.review.decidable && item.review.sanctioned !== null ? <DecisionSource source={item.review.source}/> : null}</div>
          <dl className="grid gap-2 rounded-lg border border-border bg-muted/30 p-3 text-sm sm:grid-cols-[110px_1fr]">
            <dt className="text-muted-foreground">Evidence</dt><dd>{item.state.summary}</dd>
            <dt className="text-muted-foreground">Where</dt><dd>{item.location?.display ?? "Location not reported"}{item.location?.full ? <span className="block break-all text-xs text-muted-foreground">{item.location.full}</span> : null}{item.location?.note ? <span className="block text-xs text-muted-foreground">{item.location.note}</span> : null}{item.location?.hostname_keyed ? <span className="block text-xs text-muted-foreground">Device matched by the hostname the source reported.</span> : null}</dd>
            <dt className="text-muted-foreground">Identity</dt><dd><span className="font-medium">{item.identity.summary.label}</span><span className="block text-xs text-muted-foreground">{item.identity.summary.detail}</span></dd>
          </dl>
          {detail?.meaning ? <div className="rounded-lg border border-primary/30 bg-primary/5 p-3 text-sm leading-relaxed"><p className="mb-1 text-xs font-semibold text-primary">What this means</p>{detail.meaning}</div> : null}
        </header>
        {!detail ? <div className="border-t border-border px-5 py-4">
          {error ? <p role="alert" className="text-sm text-destructive">{error}</p> : <p role="status" className="text-sm text-muted-foreground">Loading evidence and identity context…</p>}
        </div> : <>
        <Section id="review" title="Decision and review">
          {reviewable.length ? reviewable.map(record => <div key={record.id} className="space-y-1"><p className="font-medium">{record.detail.name} <span className="text-xs font-normal text-muted-foreground">· {entityKind(record.detail.kind)}</span></p><Review record={record} onChanged={onChanged}/></div>)
            : <p className="text-muted-foreground">No review decision applies to this item.</p>}
        </Section>
        <Section id="evidence" title={detail.evidence_total && detail.evidence_total > detail.evidence.length ? `Evidence chain (${detail.evidence.length} ${detail.evidence.length === 1 ? "kind" : "kinds"} · ${detail.evidence_total} records)` : `Evidence chain (${detail.evidence.length})`}>
          <ol className="space-y-3">{detail.evidence.map(evidence => <li key={`${evidence.record_id}:${evidence.state.value}:${evidence.observation_id}`} className={`rounded-lg border border-border p-3 ${evidence.in_scope ? "" : "opacity-70"}`}>
            <div className="flex flex-wrap items-center gap-1.5"><StateBadge state={evidence.state.label} value={evidence.state.value} activity={["request_observed", "running", "network_contact", "browser_visit", "dns_lookup", "activity_reported", "process_start", "stopped"].includes(evidence.state.value)}/>{(evidence.count ?? 1) > 1 ? <span className="text-[11px] font-semibold text-muted-foreground">{evidence.count} records</span> : null}{evidence.in_scope ? null : <span className="text-[11px] text-muted-foreground">Outside the {detail.scope.window_days}-day activity window</span>}</div>
            <p className="mt-2 leading-relaxed">{evidence.sentence}</p>
            {evidence.related ? <p className="mt-1 text-xs text-muted-foreground">{entityKind(evidence.related.kind)}: <span className="break-all">{evidence.related.name}</span></p> : null}
            {evidence.mcp_evidence ? <p className="mt-1 text-xs text-muted-foreground">{mcpEvidenceLabel(evidence.mcp_evidence)}</p> : null}
            <p className="mt-2 text-xs text-muted-foreground">First observed {time(evidence.first_seen)} · Last observed {time(evidence.last_seen)}</p>
            <Button size="xs" variant="link" className="mt-1 h-auto px-0" onClick={() => onEvent(evidence.observation_id)}><ExternalLink/>{(evidence.count ?? 1) > 1 ? "Show newest source event" : "Show source event"}</Button>
          </li>)}</ol>
        </Section>
        <Section id="identities" title={(item.identity.total ?? 0) > 1 ? `Associated identities (${item.identity.total})` : "Associated identities"}>
          {item.identity.roles && item.identity.roles.length && (item.identity.total ?? 0) > item.identity.associations.length
            ? <><p className="text-sm">{item.identity.roles.map(role => `${role.count} ${role.role_label}`).join(" · ")}</p><IdentityList itemKey={item.key} total={item.identity.total ?? 0}/></>
            : item.identity.associations.length ? <ul className="space-y-2">{item.identity.associations.map((association, index) => <li key={`${association.label}:${association.role}:${index}`} className="rounded-lg border border-border p-3">
            <p><span className="font-medium">{association.label ?? "Identity not reported"}</span> · {association.role_label}{association.status === "observed" ? "" : ` · ${eventLabel(association.status)}`}</p>
            <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{association.basis}{association.valid_until ? ` Valid until ${formatDateTime(association.valid_until)}.` : ""}</p>
          </li>)}</ul> : <p className="text-muted-foreground">No source reports an associated person or service identity for this evidence.</p>}
          {item.identity.device ? <p className="text-xs text-muted-foreground">Device resolution: {eventLabel(item.identity.device.status)}. {item.identity.device.reason}</p> : null}
          {item.identity.truncated ? <p className="text-xs text-muted-foreground">Only the newest supporting observations were resolved; more evidence exists.</p> : null}
          {item.identity.expired_evidence ? <p className="text-xs text-muted-foreground">{item.identity.expired_evidence} supporting observation(s) passed event retention; their identity context is unavailable.</p> : null}
          <p className="text-xs text-muted-foreground">An owner, a user who consented or a seat assignee is an association, not proof that the person used this AI. Tally never infers a request actor.</p>
        </Section>
        <Section id="timeline" title="Timeline">
          <dl className="grid gap-2 sm:grid-cols-[180px_1fr]">
            <dt className="text-muted-foreground">First observed</dt><dd>{time(detail.timeline.first_observed)}</dd>
            <dt className="text-muted-foreground">Last observed</dt><dd>{time(detail.timeline.last_observed)}</dd>
            <dt className="text-muted-foreground">Latest evidence in window</dt><dd>{time(detail.timeline.last_activity_in_scope)}</dd>
            <dt className="text-muted-foreground">Inventory state</dt><dd>{item.lifecycle.label}</dd>
          </dl>
          <ul className="list-disc space-y-1 pl-5 text-xs text-muted-foreground">{detail.timeline.notes.map(note => <li key={note}>{note}</li>)}</ul>
        </Section>
        <Section id="creator" title="Created or provisioned by" open={false}>
          {detail.creator.reported ? <ul className="space-y-1">{detail.creator.associations.map((creator, index) => <li key={index}>{creator.label ?? "Identity not reported"} <span className="text-xs text-muted-foreground">· {creator.basis}</span></li>)}</ul> : <p className="text-muted-foreground">Not reported by any connected source.</p>}
        </Section>
        {detail.related_items.length || item.related_count ? <Section id="related" title="Related" open={false}>
          {detail.related_items.length ? <RelatedAtLocation items={detail.related_items} location={item.location?.display} onOpen={onOpen}/> : null}
          {detail.records.filter(record => !item.ai_ids.includes(record.id)).length ? <div><p className="mb-2 mt-3 text-xs font-semibold text-muted-foreground">Destinations, tools and subjects</p><ul className="space-y-1 text-xs">{detail.records.filter(record => !item.ai_ids.includes(record.id)).map(record => <li key={record.id}><span className="break-all font-medium">{record.detail.name}</span> · {entityKind(record.detail.kind)}</li>)}</ul></div> : null}
        </Section> : null}
        <Section id="technical" title="Technical details" open={false}>
          <dl className="grid gap-2 text-xs sm:grid-cols-[140px_1fr]">
            <dt className="text-muted-foreground">Inventory key</dt><dd className="break-all font-mono">{item.key}</dd>
            <dt className="text-muted-foreground">Records</dt><dd className="break-all font-mono">{item.ai_ids.join(", ")}</dd>
            {item.product ? <><dt className="text-muted-foreground">Catalog product</dt><dd className="font-mono">{item.product}</dd></> : null}
            <dt className="text-muted-foreground">Sources</dt><dd>{item.sources.map(source => `${source.name} (${source.connector_type.replaceAll("_", " ")})`).join(", ")}</dd>
            {item.lifecycle.source_state ? <><dt className="text-muted-foreground">Source lifecycle</dt><dd>{eventLabel(item.lifecycle.source_state)}</dd></> : null}
          </dl>
          {detail.records.filter(record => item.ai_ids.includes(record.id)).map(record => <div key={record.id} className="rounded-lg border border-border">
            <p className="border-b border-border px-3 py-2 text-xs font-semibold">{record.detail.name} · {entityKind(record.detail.kind)} · {record.detail.connector_type.replaceAll("_", " ")}</p>
            {record.detail.software ? <SoftwareDetails record={record}/> : null}
            {record.detail.oauth ? <div className="p-3"><OAuthDetails evidence={record.detail.oauth} context={record.oauth_context}/></div> : null}
            {record.detail.saas_inventory ? <div className="p-3"><SaasInventoryDetails evidence={record.detail.saas_inventory} context={record.saas_inventory_context}/></div> : null}
            <dl className="grid gap-1.5 p-3 text-xs sm:grid-cols-[140px_1fr]">{([["Record ID", record.id], ["Platform", record.detail.platform], ["Model", record.detail.model], ["Region", record.detail.region], ["Configuration file", record.detail.config_file], ["Attribution", `${eventLabel(record.detail.confidence)} · ${record.detail.basis}`]] as [string, string | null | undefined][]).filter(([, value]) => value).map(([label, value]) => <div key={label} className="contents"><dt className="text-muted-foreground">{label}</dt><dd className="break-words">{value}</dd></div>)}</dl>
          </div>)}
          {primary ? null : <p className="text-xs text-muted-foreground">The primary inventory record is no longer retained.</p>}
        </Section>
        </>}
        <div aria-hidden="true" style={{ height: pad }}/>
      </div>
      <TocRail sections={sections} active={activeSection} onGo={go}/>
      </div>}
    </DrawerContent>
  </Drawer>;
}
