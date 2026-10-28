"use client";
import { OAuthDetails } from "../oauth-details";
import { SaasInventoryDetails } from "../saas-inventory-details";
import { useState } from "react";
import Image from "next/image";
import { ArrowUpRight, Bot, Laptop, Users } from "lucide-react";
import { Drawer, DrawerContent, DrawerDescription, DrawerTitle } from "@/components/ui/drawer";
import { Button } from "@/components/ui/button";
import { agentIdentityEvidence, agentStats, identityLabel, isConfiguration, type AgentNode } from "../../lib/agent-estate";
import { eventActivity, eventDestination, eventLabel, eventPerson, eventStatus, sourceAddresses, type EventRow } from "../../lib/event-stream";
import { mcpEvidenceLabel } from "../../lib/mcp";
import { formatDateTime } from "../../lib/datetime";
import { DirectoryEvidence } from "../directory-evidence";
import { ResourceIdentityEvidence } from "../resource-identity-evidence";
import { EventStatusBadge } from "../event-details";
import { agentLogo } from "./agent-logos";

export function AgentMapDetails({ node, onClose, onEvent, onInvestigate }: { node: AgentNode | null; onClose: () => void; onEvent: (row: EventRow) => void; onInvestigate: (id: string) => void }) {
  return <Drawer open={Boolean(node)} onOpenChange={open => { if (!open) onClose(); }}><DrawerContent>{node ? <Body key={node.id} node={node} onEvent={onEvent} onInvestigate={onInvestigate}/> : null}</DrawerContent></Drawer>;
}
function Body({ node, onEvent, onInvestigate }: { node: AgentNode; onEvent: (row: EventRow) => void; onInvestigate: (id: string) => void }) {
  const [limit, setLimit] = useState(15);
  const stats = agentStats(node.paths);
  const logo = agentLogo(node);
  return <>
    <div className="border-b border-border p-6 pr-12"><p className="mb-2 text-[10px] font-bold uppercase tracking-widest text-primary">Agent estate · {eventLabel(node.kind)}</p><div className="flex items-center gap-3">{logo ? <Image src={logo} alt="" width={36} height={36} unoptimized className="size-9 shrink-0 rounded-lg bg-white object-contain p-1"/> : null}<DrawerTitle>{node.label}</DrawerTitle></div><DrawerDescription className="mt-2 text-xs">{node.hint}. Relationships below are supported by the listed source observations.</DrawerDescription></div>
    <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-5">
      <div className="grid grid-cols-3 gap-2">{[[Bot, stats.agents, "Agents"], [Laptop, stats.devices, "Identified devices"], [Users, stats.people, "Source identities"]].map(([Icon, value, label]) => { const Symbol = Icon as typeof Bot; return <div key={String(label)} className="rounded-lg border border-border bg-card p-3"><Symbol className="mb-2 size-4 text-primary"/><p className="font-semibold">{String(value)}</p><p className="text-[11px] text-muted-foreground">{String(label)}</p></div>; })}</div>
      <p className="text-xs leading-relaxed text-muted-foreground">{stats.events} loaded events. Provider, model and MCP authorization comes from AI Registry. An observed process or client hint does not by itself identify an AI agent. Device ownership does not establish who made a request.</p>
      <h3 className="text-sm font-semibold">Source evidence</h3>
      {node.paths.slice(0, limit).map(path => {
        const { row, identity } = path, e = row.event;
        const sourceIdentity = agentIdentityEvidence(e);
        const process = e.process?.executable ?? (identity?.process?.status === "correlated" ? identity.process.process?.executable : undefined);
        return <article key={path.id} className="space-y-3 rounded-xl border border-border bg-card p-4">
          <div className="flex flex-wrap items-start justify-between gap-2"><div><p className="text-xs font-semibold">{row.connector}</p><p className="mt-1 text-[11px] text-muted-foreground">{eventActivity(row)} · {formatDateTime(e.observed_at)}</p></div><EventStatusBadge status={eventStatus(row)}/></div>
          {isConfiguration(path) ? <p className="rounded-md bg-muted/60 p-2 text-xs text-muted-foreground">Configuration or discovery evidence. This event does not prove a person used the agent.</p> : null}
          {!e.saas_inventory && !e.oauth ? <dl className="grid grid-cols-[105px_minmax(0,1fr)] gap-x-3 gap-y-2 text-xs">
            <Field label={sourceIdentity?.role ?? "Source identity"} value={sourceIdentity?.label ?? "Not reported"}/>
            <Field label="Source principal" value={e.actor?.identity?.source_subject !== sourceIdentity?.label ? e.actor?.identity?.source_subject : undefined}/>
            <Field label="Identity authority" value={e.actor?.identity?.authority ? eventLabel(e.actor.identity.authority) : undefined}/>
            <Field label="Identity reference" value={!eventPerson(e) ? e.actor?.identity?.subject_key : undefined}/>
            <Field label="Device" value={e.actor?.hostname ?? identity?.device.hostname ?? "Not reported"}/><Field label="Source IP" value={sourceAddresses(e).join(", ") || "Not reported"}/>
            {e.software ? <><Field label="Installed software" value={e.software.name}/><Field label="Version" value={e.software.version ?? "Not reported"}/><Field label="Current source state" value={eventLabel(row.software?.state ?? "unknown")}/><Field label="Latest collection" value={eventLabel(row.software?.collection_status ?? "not_collected")}/></> : null}
            <Field label="Agent" value={e.agent?.name ?? "Not identified"}/><Field label="Agent evidence" value={e.agent?.attribution_basis ?? e.agent?.attribution_confidence}/>
            <Field label="Process" value={process ?? "Not reported"}/><Field label="Process evidence" value={e.process?.executable ? "Observed by source" : process ? "Correlated by native process identity" : undefined}/><Field label="Client hint" value={e.actor?.request_client?.name}/>
            <Field label="MCP server" value={e.mcp?.server_name}/><Field label="MCP tool" value={e.mcp?.tool_name}/><Field label="MCP evidence" value={e.mcp ? mcpEvidenceLabel(e.mcp.evidence) : undefined}/>
            <Field label="Destination" value={eventDestination(e) ?? "Not reported"}/><Field label={isConfiguration(path) ? "Configured model" : "Reported model"} value={e.service?.declared_model_id ?? "Not reported"}/>
          </dl> : null}
          {e.saas_inventory ? <SaasInventoryDetails evidence={e.saas_inventory} context={row.saas_inventory}/> : null}{e.oauth ? <OAuthDetails evidence={e.oauth} context={row.oauth}/> : null}
          <DirectoryEvidence directory={identity?.directory}/>
          <ResourceIdentityEvidence resource={identity?.resource}/>
          {identity && !e.saas_inventory && !e.oauth ? <div className="space-y-2 rounded-lg border border-border/70 p-3 text-xs"><p className="font-semibold">Device correlation · {eventLabel(identity.device.status)}</p><p className="leading-relaxed text-muted-foreground">{identity.device.reason}</p>
            {identity.related_users.length ? <div><p className="mb-2 font-semibold">Related users from device evidence</p>{identity.related_users.map(user => <div key={`${user.connector_instance_id}:${user.user_id}:${user.role}`} className="mb-2 border-l-2 border-primary/30 pl-2"><p className="break-words">{identityLabel(user.identity) ?? "User identity not reported"}</p><p className="text-muted-foreground">{eventLabel(user.role)} · candidate association</p><p className="mt-1 text-[10px] text-muted-foreground">Valid from {formatDateTime(user.valid_from)}{user.valid_until ? ` until ${formatDateTime(user.valid_until)}` : ""}</p><DirectoryEvidence directory={user.directory}/><details className="mt-1 text-muted-foreground"><summary className="cursor-pointer text-[10px]">Source reference</summary><p className="mt-1 break-all text-[10px]">Connector {user.connector_instance_id}<br/>Observation {user.observation_id}</p></details></div>)}</div> : null}
            <details><summary className="cursor-pointer text-[10px] text-muted-foreground">Correlation references</summary><p className="mt-1 break-all text-[10px] text-muted-foreground">Rule: {identity.device.rule}<br/>Device: {identity.device.device_id ?? "Unresolved"}<br/>{identity.device.evidence.join(", ") || "No matching identity evidence"}</p></details>
          </div> : null}
          <div className="flex flex-wrap gap-2"><Button size="sm" variant="outline" onClick={() => onEvent(row)}>Event details<ArrowUpRight className="size-3"/></Button>{!e.saas_inventory && !e.oauth ? <Button size="sm" variant="ghost" onClick={() => onInvestigate(e.observation_id)}>Show in findings</Button> : null}</div>
          <p className="break-all font-mono text-[10px] text-muted-foreground">Event {e.observation_id}</p>
        </article>;
      })}
      {node.paths.length > limit ? <Button variant="outline" onClick={() => setLimit(old => old + 15)}>Show more evidence ({node.paths.length - limit} remaining)</Button> : null}
    </div>
  </>;
}
function Field({ label, value }: { label: string; value?: string | null }) { return value ? <><dt className="text-muted-foreground">{label}</dt><dd className="min-w-0 break-words font-medium [overflow-wrap:anywhere]">{value}</dd></> : null; }
