import { eventDestination, eventLabel, eventPerson, eventStatus, unique, type EventIdentityContext, type EventObservation, type EventRow, type EventStreamResponse } from "./event-stream";
import { mcpEvidenceLabel } from "./mcp";

export type AgentNodeKind = "saas_application" | "saas_seat" | "managed_agent_inventory" | "organisation" | "surface" | "person" | "identity" | "device" | "workload" | "agent" | "software" | "oauth_application" | "identity_application" | "oauth_token" | "oauth_grant" | "client" | "process" | "unknown" | "mcp" | "tool" | "destination";
export interface AgentPath {
  id: string; row: EventRow; identity?: EventIdentityContext;
  nodes: Array<{ key: string; kind: AgentNodeKind; label: string; hint: string; associated?: boolean }>;
  agentId?: string; parentAgentId?: string; deviceId?: string; personId?: string; destinationId?: string;
}
export interface AgentNode {
  id: string; kind: AgentNodeKind; label: string; hint: string; associated?: boolean;
  parent?: string; children: AgentNode[]; paths: AgentPath[];
}
const key = (...values: (string | undefined)[]) => JSON.stringify(values);
const discoveryKinds = new Set(["cloud_resource", "saas_capability", "kubernetes_resource", "scan_fingerprint", "registry_pull", "network_mapping"]);
const configuredEvent = (event: EventObservation) => Boolean(event.saas_inventory) || Boolean(event.software) || event.oauth?.evidence.type === "application" || event.oauth?.evidence.type === "grant" || discoveryKinds.has(event.kind) || event.mcp?.evidence === "configuration" || event.agent?.state === "declared" || event.agent?.kind === "mcp_config";
export const isConfiguration = (path: AgentPath) => configuredEvent(path.row.event);
export const identityLabel = (identity: NonNullable<AgentPath["row"]["event"]["actor"]>["identity"] | null) => identity?.email ?? identity?.display_label ?? identity?.source_subject;

/** A source identity may be a person, service principal or configuration owner. */
export function agentIdentityEvidence(event: EventObservation) {
  const identity = event.actor?.identity;
  const label = eventPerson(event) || (identity?.subject_key ? "Unresolved identity" : undefined);
  if (!label) return undefined;
  const role = event.inventory?.user_role ?? event.agent?.identity_kind ?? (identity?.authority === "cloud_iam" ? "cloud_principal" : undefined);
  const associated = event.kind === "process_start" || configuredEvent(event) || Boolean(role && !["request_actor", "process_account", "cloud_principal", "service_principal"].includes(role));
  return { label, role: role ? eventLabel(role) : "Source identity", associated,
    hint: [role ? eventLabel(role) : "Source-reported identity", configuredEvent(event) ? "configuration" : associated ? "not request actor" : undefined, !eventPerson(event) ? "name not reported" : undefined].filter(Boolean).join(" · ") };
}

/** Each path comes from ONE observation. Finding summaries are never multiplied into relationships. */
export function agentPaths(data: Pick<EventStreamResponse, "items" | "findings" | "sources" | "identities" | "mcp_decisions" | "software_states" | "oauth_states" | "saas_inventory_states">): AgentPath[] {
  const findings = new Map<string, EventRow["findings"]>();
  for (const finding of data.findings) findings.set(finding.observation_id, [...(findings.get(finding.observation_id) ?? []), finding]);
  const sources = new Map(data.sources.map(source => [source.connector_id, source.label]));
  return [...new Map(data.items.map(event => [event.observation_id, event])).values()].filter(event => (!event.saas_inventory || event.saas_inventory.evidence.type === "record") && event.kind !== "connector_health" && event.kind !== "device_inventory" && !["snapshot", "snapshot_page", "collection_progress"].includes(event.oauth?.evidence.type ?? "")).map(event => {
    const source = event.connector.instance_id;
    const scope = key(source, event.saas?.tenant_key, event.cloud?.account_key);
    const identity = data.identities?.[event.observation_id];
    const row: EventRow = { event, saas_inventory:data.saas_inventory_states?.[event.observation_id], oauth: data.oauth_states?.[event.observation_id], software: data.software_states?.[event.observation_id], findings: findings.get(event.observation_id) ?? [], connector: sources.get(source) ?? eventLabel(event.connector.connector_type), mcp: data.mcp_decisions?.[event.observation_id] };
    const nodes: AgentPath["nodes"] = [{ key: "organisation", kind: "organisation", label: "AI estate", hint: "Connected evidence" }];
    const cloud = Boolean(event.cloud?.provider) || event.kind === "kubernetes_resource";
    const saas = !cloud && event.kind !== "process_start" && (event.kind === "saas_capability" || Boolean(event.saas?.application_key));
    const surface = cloud ? "Cloud" : saas ? "SaaS" : "Corp IT";
    nodes.push({ key: surface, kind: "surface", label: surface, hint: cloud ? "Cloud resources & workloads" : saas ? "Business applications" : "People & endpoints" });
    if (event.saas_inventory?.evidence.type === "record") {
      const p = event.saas_inventory, record = event.saas_inventory.evidence.value;
      const subject = record.type !== "managed_agent" ? record.subject : null;
      nodes.push({key:key(scope,p.entity_key ?? undefined),kind:record.type === "seat_assignment" ? "saas_seat" : record.type === "managed_agent" ? "managed_agent_inventory" : "saas_application", label:record.type === "managed_agent" ? record.name : record.application.name, hint:`${eventLabel(record.type)} · ${eventLabel(row.saas_inventory?.state ?? "unknown")} · inventory only`});
      if (subject) nodes.push({key:key(scope,p.scope_key,subject.identity?.subject_key ?? subject.source_id),kind:"identity",label:subject.identity?.email ?? subject.identity?.display_label ?? subject.source_id,hint:`${eventLabel(subject.kind)} association · not request actor`,associated:true});
      return {id:event.observation_id,row,identity,nodes};
    }
    if (event.oauth) {
      const oauth = event.oauth, evidence = oauth.evidence;
      nodes.push({key:key(scope,oauth.application_key ?? undefined),kind:oauth.application?.client_id === null ? "identity_application" : "oauth_application",label:oauth.application?.name ?? "OAuth application",hint:`${eventLabel(oauth.provider)}${oauth.application?.protocol ? ` · ${eventLabel(oauth.application.protocol)}` : ""} · ${eventLabel(row.oauth?.state ?? "unknown")} · candidate identification`});
      if (evidence.type === "grant") {
        nodes.push({key:key(scope,oauth.entity_key ?? undefined),kind:"oauth_grant",label:`${eventLabel(evidence.principal.kind)} consent`,hint:`${evidence.principal.identity?.email ?? evidence.principal.source_id} · ${evidence.permissions.join(", ")} · not request actor`,associated:true});
      } else if (evidence.type === "token_metadata") {
        nodes.push({key:key(scope,oauth.entity_key ?? undefined),kind:"oauth_token",label:"Refresh-token metadata",hint:`${evidence.principal.identity?.email ?? evidence.principal.source_id} · ${eventLabel(evidence.reported_status)} · not request actor`,associated:true});
      } else if (evidence.type === "sign_in") {
        nodes.push({key:key(scope,evidence.principal.source_id),kind:"identity",label:evidence.principal.identity?.email ?? evidence.principal.source_id,hint:`${evidence.succeeded ? "Sign-in succeeded" : "Sign-in failed"} · authentication only`});
      }
      return {id:event.observation_id,row,identity,nodes};
    }
    // Canonical IDs are resolved by the backend's time-bounded identity rules. IPs and hostnames
    // alone are display evidence, never keys for joining devices across connectors.
    const resolved = identity?.device.device_id && ["observed", "correlated"].includes(identity.device.status) ? identity.device.device_id : undefined;
    const nativeDevice = ["source_native", "client_supplied"].includes(event.inventory?.device_key_kind ?? "") ? event.actor?.device_key : undefined;
    const deviceId = resolved ?? (nativeDevice && identity?.device.status !== "ambiguous" ? key(scope, nativeDevice) : undefined);
    const correlated = (cloud || saas) && !event.actor?.identity && identity?.resource?.status === "correlated" ? identity.resource.candidates[0] : undefined;
    const reportedIdentity = agentIdentityEvidence(event) ?? (correlated ? {
      label: identityLabel(correlated.identity) ?? "Unresolved identity", role: eventLabel(correlated.role), associated: true,
      hint: `Correlated ${eventLabel(correlated.role).toLowerCase()} · not request actor`,
    } : undefined);
    const person = eventPerson(event) || ((cloud || saas) ? reportedIdentity?.label : undefined);
    const directory = correlated?.directory ?? identity?.directory;
    const profile = directory?.status === "matched" ? directory.profile : null;
    const nativeIdentity = event.actor?.identity ?? correlated?.identity;
    const personId = person ? (profile ? key("scim", profile.connection_id, profile.user_id) : undefined) ?? ((cloud || saas) ? key(scope, nativeIdentity?.authority, nativeIdentity?.directory_key, nativeIdentity?.application_key, nativeIdentity?.subject_key ?? person) : identity?.source_user_id ?? key(scope, nativeIdentity?.subject_key ?? person)) : undefined;
    const role = event.inventory?.user_role;
    const actorRole = role ? eventLabel(role) : configuredEvent(event) ? "Associated user · configuration" : "Source-reported user";
    if (cloud || saas) {
      const platform = eventLabel(cloud ? event.cloud?.provider?.trim().toLowerCase() || "kubernetes" : event.agent?.platform?.trim() || event.service?.vendor_application_id?.trim() || "Business app");
      // Platforms are navigation groups across sources. Resource and agent identities below
      // them retain their connector/account/tenant scope and their original observations.
      nodes.push({ key: key("platform", platform.toLowerCase().replace(/\s+/g, " ")), kind: "surface", label: platform, hint: cloud ? "Cloud platform" : "SaaS platform" });
      if (reportedIdentity) nodes.push({ key: key("identity", personId, reportedIdentity.role, reportedIdentity.associated ? "associated" : "observed"), kind: "identity", label: profile?.display_name || reportedIdentity.label, hint: [reportedIdentity.hint, profile?.department].filter(Boolean).join(" · "), associated: reportedIdentity.associated });
      const workloadName = event.actor?.workload?.workload_name ?? event.workload?.workload_name;
      // An agent resource already has its own node. Do not insert an empty application placeholder
      // between a supplied identity and that agent; retain actual workload/application boundaries.
      const resourceIsAgent = event.agent?.name && !workloadName && (event.cloud?.resource_kind === "agent" || (!event.cloud?.resource_kind && !event.saas?.application_key));
      if (!resourceIsAgent) nodes.push({ key: key(scope, event.cloud?.resource_key ?? event.saas?.application_key ?? workloadName ?? event.agent?.key ?? "unknown"), kind: "workload", label: workloadName ?? (event.cloud?.resource_kind ? eventLabel(event.cloud.resource_kind) : "Application instance"), hint: event.cloud?.region ?? "Source-scoped resource" });
    } else {
      const owners = identity?.related_users.filter(user => (event.software ? ["assigned_owner", "primary_user", "associated_user"] : ["assigned_owner", "primary_user"]).includes(user.role) && identityLabel(user.identity)) ?? [];
      const owner = !person && new Set(owners.map(user => user.user_id)).size === 1 ? owners[0] : undefined;
      nodes.push({ key: personId ? key(personId, actorRole) : (owner ? key("associated", owner.user_id) : "unknown-person"), kind: "person", label: (person ? profile?.display_name || person : null) ?? identityLabel(owner?.identity) ?? "Unknown person", hint: person ? [actorRole, profile?.department].filter(Boolean).join(" · ") : owner ? `${eventLabel(owner.role)} · not request actor` : "User not reported", associated: event.kind === "process_start" || Boolean(owner) || Boolean(role && !["request_actor", "process_account"].includes(role)) || configuredEvent(event) });
      nodes.push({ key: deviceId ?? key("reported-endpoint", scope, event.actor?.hostname, event.actor?.source_ip), kind: "device", label: event.actor?.hostname ?? (resolved ? identity?.device.hostname : undefined) ?? (deviceId ? "Identified device" : event.actor?.source_ip ?? "Unresolved endpoints"), hint: deviceId ? resolved ? `${eventLabel(identity!.device.status)} device` : "Source device ID" : "Reported endpoint · unresolved" });
    }
    if (event.software) {
      const software = event.software;
      nodes.push({ key: key(scope, deviceId, software.key), kind: "software", label: software.name, hint: [software.version, eventLabel(row.software?.state ?? "unknown"), "Installation evidence"].filter(Boolean).join(" · ") });
      return { id: event.observation_id, row, identity, nodes, deviceId, personId };
    }
    const correlatedProcess = identity?.process?.status === "correlated" ? identity.process.process?.executable : undefined;
    const process = event.process?.executable ?? correlatedProcess;
    const mcp = Boolean(event.mcp) || ["mcp_server", "mcp_config"].includes(event.agent?.kind ?? "");
    const agent = mcp ? undefined : event.agent?.name;
    const client = event.actor?.request_client?.name;
    const agentKey = event.agent?.key ?? agent;
    const resourceLocation = key(scope, event.cloud?.resource_key ?? event.saas?.application_key);
    const location = cloud || saas ? resourceLocation : deviceId ?? resourceLocation;
    const scopedNodeKey = (...values: (string | undefined)[]) => cloud || saas ? key(location, ...values) : key(...values);
    const agentId = agent ? key(location, agentKey) : undefined;
    const parentAgentId = event.agent?.parent_key ? key(location, event.agent.parent_key) : undefined;
    if (parentAgentId) nodes.push({ key: scopedNodeKey("agent", event.agent!.parent_key), kind: "agent", label: event.agent!.parent_name ?? "Parent agent", hint: "Source-reported parent agent" });
    if (!mcp || !parentAgentId) nodes.push({ key: scopedNodeKey(agent ? "agent" : process ? "process" : client ? "client" : "unknown", agentKey ?? process ?? client ?? "unknown"), kind: agent ? "agent" : process ? "process" : client ? "client" : "unknown", label: agent ?? process ?? (client ? eventLabel(client) : "Unknown agent"), hint: event.kind === "process_start" ? "Process start · candidate identification" : agent ? configuredEvent(event) ? "Configured agent" : "Identified agent" : process ? correlatedProcess && !event.process?.executable ? "Correlated process" : "Observed process" : client ? "Client hint · source reported" : "Agent not reported" });
    if (mcp) nodes.push({ key: scopedNodeKey("mcp", event.mcp?.server_key ?? event.agent?.key ?? event.agent?.name), kind: "mcp", label: event.mcp?.server_name ?? event.agent?.name ?? "MCP server", hint: event.kind === "process_start" ? "Process start · MCP candidate" : event.mcp ? mcpEvidenceLabel(event.mcp.evidence) : event.agent?.kind === "mcp_config" ? "MCP configuration file · server not identified" : "MCP source hint" });
    if (event.mcp?.tool_name) nodes.push({ key: scopedNodeKey("mcp-tool", event.mcp.server_key, event.mcp.tool_name), kind: "tool", label: event.mcp.tool_name, hint: mcpEvidenceLabel(event.mcp.evidence) });
    const destination = eventDestination(event);
    // A configured model is displayed as configuration; a vendor domain never proves a model.
    const model = event.service?.declared_model_id;
    const destinationId = destination ?? (model ? key("model", model) : undefined);
    if (destinationId) nodes.push({ key: key(destination, model), kind: "destination", label: destination ?? model!, hint: model && destination ? model : configuredEvent(event) ? "Configured destination" : "Observed destination" });
    return { id: event.observation_id, row, identity, nodes, agentId, parentAgentId, deviceId, personId, destinationId };
  });
}

export function agentTree(paths: AgentPath[]): AgentNode {
  const root: AgentNode = { id: "estate", kind: "organisation", label: "AI estate", hint: "Connected evidence", paths: [], children: [] };
  const index = new Map<string, AgentNode>();
  for (const path of paths) {
    let parent = root; root.paths.push(path);
    for (const node of path.nodes.slice(1)) {
      const id = `${parent.id}/${encodeURIComponent(node.key)}`;
      let child = index.get(id);
      if (!child) { child = { ...node, id, parent: parent.id, paths: [], children: [] }; index.set(id, child); parent.children.push(child); }
      child.paths.push(path); parent = child;
    }
  }
  function sort(node: AgentNode) { node.children.sort((a, b) => a.label.localeCompare(b.label) || a.id.localeCompare(b.id)); node.children.forEach(sort); }
  sort(root); return root;
}
export function agentStats(paths: AgentPath[]) {
  return { events: new Set(paths.map(path => path.id)).size, agents: unique(paths.flatMap(path => [path.agentId, path.parentAgentId])).length,
    devices: unique(paths.map(path => path.deviceId)).length, people: unique(paths.filter(path => path.row.event.kind !== "process_start").map(path => path.personId)).length,
    destinations: unique(paths.map(path => path.destinationId)).length, unsanctioned: paths.filter(path => eventStatus(path.row) === "unsanctioned").length,
    unknown: paths.filter(path => path.nodes.some(node => node.kind === "unknown")).length };
}
export function searchAgentPaths(paths: AgentPath[], query: string) {
  const term = query.trim().toLocaleLowerCase();
  return term ? paths.filter(path => [...path.nodes.flatMap(node => [node.label, node.hint]), path.row.connector, eventPerson(path.row.event), path.row.event.actor?.identity?.source_subject, path.row.event.actor?.identity?.subject_key, path.row.event.actor?.hostname, path.row.event.actor?.source_ip, path.row.event.process?.executable,
    ...path.row.findings.flatMap(finding => [finding.provider.name, finding.model?.name]),
    ...(path.identity?.directory?.status === "matched" ? [path.identity.directory.profile?.department, path.identity.directory.profile?.display_name, ...(path.identity.directory.profile?.groups.map(group => group.name) ?? [])] : []), ...(path.identity?.related_users.map(user => identityLabel(user.identity)) ?? [])].some(value => value?.toLocaleLowerCase().includes(term))) : paths;
}
export function flattenAgentTree(root: AgentNode): AgentNode[] { return [root, ...root.children.flatMap(flattenAgentTree)]; }
export interface PositionedAgentNode { node: AgentNode; x: number; y: number; hidden: number }
export function agentColumns(nodes: PositionedAgentNode[]) {
  const labels: Record<AgentNodeKind, string> = {saas_application: "INSTALLED APP", saas_seat: "ASSIGNED SEAT", managed_agent_inventory: "CONFIGURED AGENT", identity_application: "IDENTITY APPLICATION", oauth_token: "TOKEN METADATA", oauth_application: "OAUTH APPLICATION", oauth_grant: "OAUTH CONSENT", organisation: "ORGANISATION", surface: "PLATFORM", person: "PERSON", identity: "IDENTITY", device: "DEVICE", workload: "WORKLOAD", agent: "AGENT", software: "SOFTWARE", client: "CLIENT", process: "PROCESS", unknown: "AGENT", mcp: "MCP SERVER", tool: "MCP TOOL", destination: "DESTINATION" };
  const columns = new Map<number, Set<string>>();
  for (const { node, x } of nodes) {
    const column = columns.get(x) ?? new Set<string>();
    column.add(node.kind === "surface" && x === 315 ? "SURFACE" : labels[node.kind]);
    columns.set(x, column);
  }
  return [...columns].sort(([a], [b]) => a - b).map(([x, values]) => ({ x, labels: [...values].sort() }));
}
export function layoutAgentTree(root: AgentNode, expanded: Set<string>, limits: Record<string, number> = {}) {
  const nodes: PositionedAgentNode[] = []; const links: Array<{ source: PositionedAgentNode; target: PositionedAgentNode }> = [];
  let leaf = 0;
  function visit(node: AgentNode, depth: number): PositionedAgentNode {
    const visible = expanded.has(node.id) ? node.children.slice(0, limits[node.id] ?? 12) : [];
    const children = visible.map(child => visit(child, depth + 1));
    const placed = { node, x: 110 + depth * 205, y: children.length ? (children[0].y + children[children.length - 1].y) / 2 : 95 + leaf++ * 110, hidden: expanded.has(node.id) ? node.children.length - visible.length : 0 };
    nodes.push(placed); children.forEach(target => links.push({ source: placed, target })); return placed;
  }
  visit(root, 0);
  return { nodes, links, width: Math.max(...nodes.map(node => node.x)) + 110, height: Math.max(260, leaf * 110 + 105) };
}
