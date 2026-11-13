"use client";
import { OAuthDetails } from "./oauth-details";
import { SaasInventoryDetails } from "./saas-inventory-details";

import { FindingActivity } from "./finding-activity";
import Link from "next/link";
import { useState, type ReactNode } from "react";
import { ArrowRight, Bot, Check, ChevronDown, Copy, Globe, Laptop, Plug, ShieldCheck, ShieldQuestion, ShieldX, UserRound } from "lucide-react";
import { Drawer, DrawerContent, DrawerDescription, DrawerTitle } from "@/components/ui/drawer";
import { Button } from "@/components/ui/button";
import { SectionedPanel, type TocSection } from "@/components/ui/toc-rail";
import { authorizationReason, eventActivity, eventDestination, eventHandoff, eventLabel, eventModels, eventPerson, eventProviders, eventStatus, sourceAddresses, type EventRow, type EventStatus } from "../lib/event-stream";
import { formatDateTime } from "../lib/datetime";
import { setRegistrySanction } from "../lib/tally";
import { connectorTypeLabel } from "../lib/connector-catalog";
import { mcpEvidenceLabel, saveMcpDecision } from "../lib/mcp";
import { useCurrentUser } from "../lib/current-user";

const statusStyle = {
  saas_inventory: {label: "SaaS inventory", icon: Plug, className: "border-border bg-muted text-muted-foreground"},
  process_start: {label: "Process start", icon: Bot, className: "border-border bg-muted text-muted-foreground"},
  application_configuration: {label: "Application configuration", icon: Plug, className: "border-border bg-muted text-muted-foreground"},
  token_metadata: {label: "Refresh-token metadata", icon: Plug, className: "border-border bg-muted text-muted-foreground"},
  oauth_configuration: { label: "OAuth configuration", icon: Plug, className: "border-border bg-muted text-muted-foreground" },
  authentication: { label: "Authentication", icon: UserRound, className: "border-border bg-muted text-muted-foreground" },
  installation: { label: "Installation evidence", icon: Laptop, className: "border-border bg-muted text-muted-foreground" },
  unsanctioned: { label: "Unsanctioned", icon: ShieldX, className: "border-red-500/25 bg-red-500/10 text-red-700 dark:text-red-400" },
  authorization_queue: { label: "Authorization Queue", icon: ShieldQuestion, className: "border-amber-500/25 bg-amber-500/10 text-amber-800 dark:text-amber-400" },
  sanctioned: { label: "Sanctioned", icon: ShieldCheck, className: "border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400" },
};
export function EventStatusBadge({ status }: { status: EventStatus }) {
  const style = statusStyle[status], Icon = style.icon;
  return <span className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-1 text-[10px] font-bold ${style.className}`}><Icon className="size-3.5 shrink-0"/>{style.label}</span>;
}

export function EventDetails({ row, onClose, onInvestigate, onReviewed }: { row: EventRow | null; onClose: () => void; onInvestigate: (query: string) => void; onReviewed?: (complete: boolean) => void }) {
  const [current, setCurrent] = useState(row);
  if (row && row !== current) setCurrent(row);
  return <Drawer open={Boolean(row)} onOpenChange={open => { if (!open) onClose(); }}>
    <DrawerContent showTOC>{current ? <EventDetailsBody key={current.event.observation_id} row={current} onInvestigate={onInvestigate} onReviewed={onReviewed}/> : null}</DrawerContent>
  </Drawer>;
}
function EventDetailsBody({ row, onInvestigate, onReviewed }: { row: EventRow; onInvestigate: (query: string) => void; onReviewed?: (complete: boolean) => void }) {
  const e = row.event, person = eventPerson(e), ips = sourceAddresses(e), destination = eventDestination(e);
  const saasEvidence = e.saas_inventory?.evidence;
  const saasRecord = saasEvidence?.type === "record" ? saasEvidence.value : null;
  const saasSubject = saasRecord && saasRecord.type !== "managed_agent" ? saasRecord.subject : null;
  const saasCollection = saasEvidence?.type === "collection_progress" ? saasEvidence.value.status : row.saas_inventory?.collection_status ?? (saasEvidence?.type === "snapshot_page" && saasEvidence.value.final_page ? saasEvidence.value.snapshot.status : "not_collected");
  const providers = eventProviders(row), models = eventModels(row), status = eventStatus(row);
  const oauthPrincipal = e.oauth && (e.oauth.evidence.type === "grant" || e.oauth.evidence.type === "sign_in" || e.oauth.evidence.type === "token_metadata") ? e.oauth.evidence.principal : undefined;
  const workload = e.workload?.workload_name ? e.workload : e.actor?.workload;
  const [copyState, setCopyState] = useState("");
  async function copy(value: string, label: string) {
    try { await navigator.clipboard.writeText(value); setCopyState(`${label} copied`); }
    catch { setCopyState("Copy unavailable. Select the field text to copy it."); }
  }
  const field = (label: string, value?: string | number | null, mono = false, required = false) => value !== undefined && value !== null && value !== "" || required ? <div key={label} className="flex items-start justify-between gap-4 border-b border-border/40 py-2.5 text-xs last:border-0">
    <dt className="shrink-0 pt-0.5 text-muted-foreground">{label}</dt>
    <dd className="flex min-w-0 items-start gap-2 text-right"><span className={`min-w-0 select-text break-words [overflow-wrap:anywhere] ${mono ? "font-mono text-[11px]" : "font-medium"}`}>{value ?? "Not reported"}</span>{value !== undefined && value !== null && value !== "" ? <button type="button" aria-label={`Copy ${label.toLowerCase()}`} title={`Copy ${label.toLowerCase()}`} className="shrink-0 rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground" onClick={() => void copy(String(value), label)}><Copy className="size-3.5"/></button> : null}</dd>
  </div> : null;
  const sections: Array<TocSection & { body: ReactNode }> = [];
  const add = (title: string, body: ReactNode) => { sections.push({ id: title.toLowerCase().replace(/[^a-z0-9]+/g, "-"), title, body }); };
  add("Overview", <section data-drawer-section="Overview" className="grid gap-3 sm:grid-cols-2" aria-label="Activity overview">
    {e.saas_inventory ? <Summary icon={UserRound} label={saasSubject ? "Associated subject" : "Evidence"} value={saasSubject ? `${eventLabel(saasSubject.kind)} · ${saasSubject.identity?.email ?? saasSubject.identity?.display_label ?? saasSubject.source_id}` : eventActivity(row)} secondary={saasSubject ? "Not a request actor" : "Inventory only"}/> : <Summary icon={UserRound} label={e.oauth ? e.oauth.evidence.type === "grant" ? "Consent subject" : e.oauth.evidence.type === "sign_in" ? "Sign-in principal" : e.oauth.evidence.type === "token_metadata" ? "Token subject" : "Evidence" : e.inventory?.user_role ? eventLabel(e.inventory.user_role) : "Source identity"} value={e.oauth ? oauthPrincipal ? `${eventLabel(oauthPrincipal.kind)} · ${oauthPrincipal.identity?.email ?? oauthPrincipal.source_id}` : eventActivity(row) : person ?? "Not identified"} secondary={e.oauth?.evidence.type === "grant" || e.oauth?.evidence.type === "token_metadata" ? "Not a request actor" : e.actor?.identity?.source_subject_kind === "source_user_id" && !e.actor.identity.email ? "Source user ID" : undefined}/>}
    {e.saas_inventory ? <Summary icon={Plug} label="Dataset" value={eventLabel(e.saas_inventory.dataset)} secondary={eventLabel(saasCollection)}/> : e.oauth ? <Summary icon={Plug} label="Dataset" value={eventLabel(e.oauth.dataset)} secondary={eventLabel(row.oauth?.collection_status ?? "not_collected")}/> : <Summary icon={Laptop} label="Endpoint" value={e.actor?.hostname ?? ips[0] ?? "Not reported"} secondary={e.actor?.hostname ? ips.join(" · ") : undefined}/>}
    <Summary icon={Bot} label={e.saas_inventory ? "Inventory application" : e.kind === "process_start" ? "Process candidate" : e.oauth ? e.oauth.application?.client_id === null ? "Identity application" : "OAuth application" : e.software ? "Installed application" : e.mcp ? "MCP server / tool" : "AI provider / model"} value={e.kind === "process_start" ? e.agent?.name ?? e.process?.executable ?? "Not identified" : providers.join(", ") || "Provider not identified"} secondary={e.saas_inventory ? "Inventory only" : e.kind === "process_start" ? "Start reported · current liveness unknown" : e.oauth ? "Source-reported candidate" : e.software ? e.software.version ?? "Version not reported" : e.mcp ? e.mcp.tool_name ?? "Tool not reported" : models.join(", ") || "Model not reported"}/>
    <Summary icon={Plug} label="Connector" value={row.connector} secondary={connectorTypeLabel(e.connector.connector_type)}/>
  </section>);
  if (!e.saas_inventory && !e.software && !e.oauth && e.kind !== "process_start") add("Authorization", <Section title="Authorization">
    <p className={`text-sm font-semibold leading-relaxed ${status === "unsanctioned" ? "text-red-700 dark:text-red-400" : "text-foreground"}`}>{authorizationReason(row)}</p>
    <p className="mt-2 text-xs leading-relaxed text-muted-foreground">Current registry decisions. The source-reported action below describes what happened at the time of this event.</p>
    {row.findings.length && !e.mcp ? <div className="mt-3 divide-y divide-border/50">{row.findings.map(f => <div key={f.finding_id} className="py-2.5 text-xs"><div className="flex items-center justify-between gap-3"><span className="font-semibold">{f.provider.name}{f.model ? ` / ${f.model.name}` : ""}</span><EventStatusBadge status={f.status}/></div><p className="mt-1.5 text-muted-foreground">Provider: {decision(f.provider.sanctioned)}{f.model ? ` · Model: ${decision(f.model.sanctioned)}` : ""}{f.model_version ? ` · Version: ${f.model_version}` : ""}</p></div>)}</div> : null}
    {e.mcp ? <McpEventReview row={row} onReviewed={onReviewed}/> : status === "authorization_queue" ? <ReviewDecisions row={row} onReviewed={onReviewed}/> : null}
  </Section>);
  if (e.kind === "process_start") add("Process-start evidence", <Section title="Process-start evidence"><p className="text-xs text-muted-foreground">The source reports process creation. This does not establish that it is still running, that an AI request occurred, or that an MCP server was negotiated or invoked. The reported account is a process account, not a request actor.</p><dl>{field("Identification", e.agent?.attribution_basis)}</dl></Section>);
  if (!e.saas_inventory && !e.oauth) add(e.kind === "process_start" ? "Process account & endpoint" : "Person & endpoint", <Section title={e.kind === "process_start" ? "Process account & endpoint" : "Person & endpoint"}>
    {!person ? <p className="mb-2 text-xs leading-relaxed text-muted-foreground">This source did not identify a person. Use the hostname, source IP, or workload to investigate ownership.</p> : null}
    <dl>{field(e.kind === "process_start" ? "Process account" : "Person", person, false, true)}{field("Source user ID", e.actor?.identity?.source_subject !== person ? e.actor?.identity?.source_subject : undefined)}{field("Identity source", e.actor?.identity?.authority ? eventLabel(e.actor.identity.authority) : undefined)}{field("Hostname", e.actor?.hostname, true, true)}{field("Source IP", ips.join(", ") || undefined, true, true)}{field("Device reference", e.actor?.device_key, true)}</dl>
    <div className="mt-3 flex flex-wrap gap-2">{person ? <Pivot label="Person activity" value={person} onInvestigate={onInvestigate}/> : null}{e.actor?.hostname || ips[0] ? <Pivot label="Endpoint activity" value={e.actor?.hostname ?? ips[0]} onInvestigate={onInvestigate}/> : null}</div>
  </Section>);
  if (e.saas_inventory) add("SaaS inventory", <SaasInventoryDetails evidence={e.saas_inventory} context={row.saas_inventory}/>);
  if (e.oauth) add("OAuth evidence", <OAuthDetails evidence={e.oauth} context={row.oauth}/>);
  if (e.software) add("Installed software", <Section title="Installed software">
    <p className="mb-3 text-xs text-muted-foreground">The MDM reports an AI-capable application installed on this device. This does not establish execution, enabled AI features, model use, or an AI request.</p>
    <dl>{field("Application", e.software.name)}{field("Version", e.software.version ?? "Not reported")}{field("Publisher", e.software.publisher ?? "Not reported")}{field("Bundle identifier", e.software.bundle_id ?? undefined, true)}{field("Source application ID", e.software.source_id, true)}{field("Current source state", eventLabel(row.software?.state ?? "unknown"))}{field("Latest collection", eventLabel(row.software?.collection_status ?? "not_collected"))}{field("Last complete collection", row.software?.last_complete ? formatDateTime(row.software.last_complete) : "Not available")}{field("Software reported at", e.software.reported_at ? formatDateTime(e.software.reported_at) : "Not supplied by source")}{field("Identification", `${e.software.signature_id} · ${e.software.signature_version} · ${eventLabel(e.software.match_basis)}`)}</dl>
    <p className="mt-2 text-xs text-muted-foreground">“No longer reported” describes absence from a complete source snapshot, not confirmed uninstallation. Failed collections preserve the last complete evidence; inventory older than seven days is marked stale.</p>
  </Section>);
  if (!e.saas_inventory && !e.software && !e.oauth) add("Process & attribution", <Section title="Process & attribution">
    <dl>{field("Executable",e.process?.executable,true,true)}{field("Process ID",e.process?.pid,true)}{field("Native process ID",e.process?.unique_id,true)}{field("Process started",e.process?.started_at ? formatDateTime(e.process.started_at) : undefined)}{field("Parent executable",e.process?.parent_executable,true)}{field("Parent process ID",e.process?.parent_pid,true)}{field("Parent native ID",e.process?.parent_unique_id,true)}{field("User role",e.inventory?.user_role ? eventLabel(e.inventory.user_role) : "Source-reported association")}</dl>
    <p className="mt-2 text-xs text-muted-foreground">Client hints and assigned owners do not establish the initiating executable or request actor.</p>
  </Section>);
  if (row.findings[0] && !e.mcp) add("Linked activity", <section data-drawer-section="Linked attribution"><FindingActivity findingId={row.findings[0].finding_id} observationId={e.observation_id}/></section>);
  if (e.mcp) add("MCP server & tool", <Section title="MCP server & tool"><dl>{field("MCP server", e.mcp.server_name)}{field("MCP tool", e.mcp.tool_name ?? "Not reported")}{field("Method", e.mcp.method)}{field("MCP evidence", mcpEvidenceLabel(e.mcp.evidence))}{field("Decision source", row.mcp?.decision_source ? eventLabel(row.mcp.decision_source) : "Authorization Queue")}</dl><p className="mt-2 text-xs text-muted-foreground">Only identifiers are retained. Arguments, results and tool schemas are discarded.</p></Section>);
  if (!e.saas_inventory && !e.software && !e.oauth && e.kind !== "process_start") add("AI service & destination", <Section title="AI service & destination">
    <dl>{field("Provider", providers.join(", ") || undefined, false, true)}{field("Model", models.join(", ") || undefined, false, true)}{field("Reported model ID", e.service?.declared_model_id, true)}{field("Destination hostname", e.destination?.host ?? e.service?.tls_server_name, true, true)}{field("Destination IP", e.destination?.ip, true)}{field("Destination port", e.destination?.port ?? e.network?.destination_port)}{field("Service path", e.destination?.path_prefix, true)}{field("Application", e.service?.vendor_application_id)}</dl>
    {destination ? <div className="mt-3"><Pivot label="Destination activity" value={destination} onInvestigate={onInvestigate}/></div> : null}
  </Section>);
  add("Activity & evidence", <Section title="Activity & evidence">
    <dl>{field("Activity", eventActivity(row))}{field("Observed", formatDateTime(e.observed_at))}{field("Received", formatDateTime(e.received_at))}{field("Connector", row.connector)}{field("Source action", e.outcome?.action ? eventLabel(e.outcome.action) : undefined, false, true)}{field("Source result", e.outcome?.result ? eventLabel(e.outcome.result) : undefined, false, true)}{field("Response code", e.outcome?.response_code)}{field("Client / framework", e.actor?.request_client?.name ? eventLabel(e.actor.request_client.name) : undefined)}{field("Source agent ID", e.actor?.request_client?.agent_id, true)}{field("Agent", e.agent?.name)}{field("Agent platform", e.agent?.platform)}{field("Process ID", e.agent?.process_id, true)}{field("Attribution", e.agent?.attribution_basis ? eventLabel(e.agent.attribution_basis) : undefined)}{field("Protocol", e.network?.protocol?.toUpperCase())}{field("Direction", e.network?.direction ? eventLabel(e.network.direction) : undefined)}{field("Bytes sent", e.network?.bytes_sent?.toLocaleString())}{field("Bytes received", e.network?.bytes_received?.toLocaleString())}{field("Request count", e.network?.request_count?.toLocaleString())}</dl>
    {["saas_inventory", "software_inventory", "cloud_resource", "kubernetes_resource", "scan_fingerprint", "saas_capability", "network_mapping"].includes(e.kind) ? <p className="mt-3 rounded-lg bg-muted/50 p-3 text-xs leading-relaxed text-muted-foreground">This is discovery or configuration evidence. It does not by itself establish that a person made an AI request.</p> : null}
    {e.actor?.request_client?.name ? <p className="mt-2 text-xs text-muted-foreground">The client / framework is a source-reported hint.</p> : null}
  </Section>);
  if (!e.saas_inventory && (e.cloud || workload?.workload_name || e.saas)) add("Cloud & workload", <Section title="Cloud & workload"><dl>{field("Cloud provider", e.cloud?.provider ? eventLabel(e.cloud.provider) : undefined)}{field("Cloud service", e.cloud?.provider_service ? eventLabel(e.cloud.provider_service) : undefined)}{field("Region", e.cloud?.region)}{field("Resource type", e.cloud?.resource_kind ? eventLabel(e.cloud.resource_kind) : undefined)}{field("Resource state", e.cloud?.lifecycle_state ? eventLabel(e.cloud.lifecycle_state) : undefined)}{field("Namespace", workload?.namespace_name, true)}{field("Workload", workload?.workload_name, true)}{field("Workload type", workload?.workload_kind ? eventLabel(workload.workload_kind) : undefined)}{field("Runtime image", workload?.runtime_image, true)}{field("Capability state", e.saas?.capability_state ? eventLabel(e.saas.capability_state) : undefined)}</dl></Section>);
  add("Source references", <Section title="Source references"><dl>{field("Event ID", e.observation_id, true)}{field("Source record ID", e.source?.source_record_id, true)}{field("Connector ID", e.connector.instance_id, true)}{field("Probe ID", e.source?.probe_id, true)}</dl></Section>);
  return <>
    <div className="shrink-0 border-b border-border/80 bg-card/95 py-4 pl-5 pr-12">
      <DrawerTitle className="flex flex-wrap items-center gap-2.5"><span className="flex size-8 items-center justify-center rounded-lg border border-border bg-primary/10 text-primary"><Bot className="size-4"/></span><span className="text-sm font-bold">{providers[0] ?? destination ?? "AI activity"}{providers.length > 1 ? ` +${providers.length - 1}` : ""}</span><EventStatusBadge status={status}/></DrawerTitle>
      <DrawerDescription className="mt-2 text-xs">{eventActivity(row)} · {formatDateTime(e.observed_at)}</DrawerDescription>
    </div>
    <SectionedPanel sections={sections} className="space-y-5 px-5 py-5"/>
    <div className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-t border-border/80 bg-card px-5 py-3">
      <p role="status" className="text-xs text-muted-foreground">{copyState}</p>
      <Button size="sm" onClick={() => void copy(eventHandoff(row), "Investigation details")}>{copyState === "Investigation details copied" ? <Check className="size-3.5"/> : <Copy className="size-3.5"/>}Copy investigation details</Button>
    </div>
  </>;
}
function McpEventReview({ row, onReviewed }: { row: EventRow; onReviewed?: (complete: boolean) => void }) {
  const user = useCurrentUser();
  const [busy, setBusy] = useState(false), [error, setError] = useState("");
  async function save(value: boolean, tool?: string) {
    setBusy(true); setError("");
    try { await saveMcpDecision([row.event.mcp!.server_key], value, tool); onReviewed?.(true); }
    catch (error) { setError(error instanceof Error ? error.message : "Could not save the decision."); }
    finally { setBusy(false); }
  }
  return <div className="mt-3 space-y-3 rounded-lg border border-border p-3 text-xs"><p>Tools inherit the server decision. An explicit tool override takes precedence.</p>{user?.role === "admin" ? <><div className="flex flex-wrap gap-2"><Button size="sm" disabled={busy} onClick={() => void save(true)}>Sanction MCP server</Button><Button size="sm" variant="outline" disabled={busy} onClick={() => void save(false)}>Unsanction MCP server</Button></div>{row.event.mcp?.tool_name ? <div className="flex flex-wrap gap-2"><Button size="sm" variant="outline" disabled={busy} onClick={() => void save(true, row.event.mcp?.tool_name)}>Sanction this tool</Button><Button size="sm" variant="outline" disabled={busy} onClick={() => void save(false, row.event.mcp?.tool_name)}>Unsanction this tool</Button></div> : null}</> : null}<Link href="/registry?tab=mcp" className="text-primary underline">Open MCP Registry</Link>{error ? <p role="alert" className="text-destructive">{error}</p> : null}</div>;
}
function ReviewDecisions({ row, onReviewed }: { row: EventRow; onReviewed?: (complete: boolean) => void }) {
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState("");
  const [failed, setFailed] = useState(false);
  const [decided, setDecided] = useState<string[]>([]);
  const entities = [...new Map(row.findings.flatMap(finding => [
    ...(finding.provider.sanctioned === null ? [{ kind: "provider" as const, entity: finding.provider }] : []),
    ...(finding.model?.sanctioned === null ? [{ kind: "model" as const, entity: finding.model }] : []),
  ]).map(item => [`${item.kind}:${item.entity.id}`, item])).values()].filter(item => !decided.includes(`${item.kind}:${item.entity.id}`));
  async function decide(kind: "provider" | "model", id: string, sanctioned: boolean) {
    setPending(true); setMessage("");
    const result = await setRegistrySanction(kind, [id], sanctioned);
    setPending(false); setFailed(!result.ok);
    if (!result.ok) { setMessage(result.error); return; }
    setDecided(old => [...old, `${kind}:${id}`]);
    setMessage(entities.length > 1 && sanctioned ? "Decision saved. Review the remaining provider or model to finish." : "Decision saved. Reload the view to see the current status.");
    onReviewed?.(!sanctioned || entities.length === 1);
  }
  return <div className="mt-4 space-y-3 rounded-lg border border-amber-500/25 bg-amber-500/5 p-3">
    <h3 className="text-xs font-semibold">Review this activity</h3>
    <p className="text-xs leading-relaxed text-muted-foreground">{entities.length ? "Review the source evidence, then decide whether the provider or model is sanctioned. This decision applies to that provider or model across Tally." : "No provider or model decision is linked to this event. Inspect the destination and source evidence to identify the AI service."}</p>
    {entities.map(({ kind, entity }) => <div key={`${kind}:${entity.id}`} className="space-y-2">
      <p className="text-xs font-medium">{kind === "provider" ? "Provider" : "Model"}: {entity.name}</p>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="outline" disabled={pending} aria-label={`Sanction ${kind} ${entity.name}`} onClick={() => void decide(kind, entity.id, true)}>Mark sanctioned</Button>
        <Button size="sm" variant="outline" disabled={pending} aria-label={`Mark ${kind} ${entity.name} unsanctioned`} onClick={() => void decide(kind, entity.id, false)}>Mark unsanctioned</Button>
      </div>
    </div>)}
    <Link href="/registry" className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline">Open AI Registry<ArrowRight className="size-3"/></Link>
    {message ? <p role={failed ? "alert" : "status"} className={`text-xs ${failed ? "text-destructive" : "text-muted-foreground"}`}>{message}</p> : null}
  </div>;
}
const decision = (value: boolean | null) => value === null ? "Awaiting decision" : value ? "Sanctioned" : "Unsanctioned";
function Summary({ icon: Icon, label, value, secondary }: { icon: typeof Globe; label: string; value: string; secondary?: string }) {
  return <div className="flex min-w-0 items-start gap-3 rounded-xl border border-border/60 bg-card p-3.5 shadow-xs"><span className="flex size-8 shrink-0 items-center justify-center rounded-lg border border-border/45 bg-primary/5 text-primary"><Icon className="size-4"/></span><div className="min-w-0"><p className="text-[10px] font-bold uppercase tracking-wider text-muted-foreground">{label}</p><p className="mt-1 break-words text-xs font-semibold [overflow-wrap:anywhere]">{value}</p>{secondary ? <p className="mt-1 break-words text-[11px] text-muted-foreground [overflow-wrap:anywhere]">{secondary}</p> : null}</div></div>;
}
function Section({ title, children }: { title: string; children: ReactNode }) {
  return <details open data-drawer-section={title} className="group rounded-xl border border-border/60 bg-card/70 p-4 shadow-xs"><summary className="flex cursor-pointer items-center justify-between gap-2 text-[10px] font-bold uppercase tracking-wider text-muted-foreground"><span>{title}</span><ChevronDown className="size-3.5 transition-transform group-open:rotate-180"/></summary><div className="pt-3">{children}</div></details>;
}
function Pivot({ label, value, onInvestigate }: { label: string; value: string; onInvestigate: (query: string) => void }) {
  return <button type="button" onClick={() => onInvestigate(value)} className="inline-flex items-center gap-1.5 rounded-md border border-border bg-background px-2.5 py-1.5 text-xs font-medium text-primary hover:bg-muted">{label}<ArrowRight className="size-3"/></button>;
}
