"use client";
import { useMemo, useState, type KeyboardEvent } from "react";
import { Bot, Boxes, Building2, Cloud, Cpu, Expand, KeyRound, Laptop, MapPin, Minus, Network, Plug, Plus, Server, TerminalSquare } from "lucide-react";
import type { InventoryGraph, InventoryGraphNode } from "../../lib/ai-inventory";
import styles from "../agent-map/agent-map.module.css";
import { aiLogo } from "./inventory-list";

const surfaceIcons: Record<string, typeof Bot> = { device_app: Laptop, agent: TerminalSquare, network: Network, saas_app: Boxes, oauth_app: KeyRound, managed_agent: Bot, cloud_resource: Cloud, mcp: Plug, local_model: Cpu };
const colors = { estate: "#6366f1", surface: "#059669", location: "#0f766e", item: "#334155" };
const columns = ["AI ESTATE", "SURFACE", "DEVICE · TENANT · WORKLOAD", "AI"];
const short = (value: string, max = 26) => value.length > max ? `${value.slice(0, max - 1)}…` : value;
const activate = (event: KeyboardEvent, action: () => void) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); action(); } };

interface Placed { node: InventoryGraphNode; parent?: InventoryGraphNode; x: number; y: number; depth: number }

/** Columns per depth; a parent sits midway between its visible children. */
export function layoutInventoryGraph(root: InventoryGraphNode, expanded: Set<string>) {
  const placed: Placed[] = [], links: Array<[Placed, Placed]> = [];
  let row = 0;
  function visit(node: InventoryGraphNode, depth: number, parent?: InventoryGraphNode): Placed {
    const children = expanded.has(node.id) ? node.children.map(child => visit(child, depth + 1, node)) : [];
    const y = children.length ? (children[0].y + children[children.length - 1].y) / 2 : 70 + row++ * 92;
    const item = { node, parent, x: 90 + depth * 230, y, depth };
    placed.push(item); children.forEach(child => links.push([item, child]));
    return item;
  }
  visit(root, 0);
  return { placed, links, width: 90 + 3 * 230 + 160, height: Math.max(240, 70 + row * 92) };
}

const decisionText = { sanctioned: "Sanctioned", unsanctioned: "Unsanctioned", authorization_queue: "Awaiting decision" } as const;

function hint(node: InventoryGraphNode) {
  if (node.kind === "item") return node.state?.label ?? "";
  const count = node.count ?? 0;
  return `${count} AI ${count === 1 ? "item" : "items"}`;
}

/** Spoken and tooltip detail: evidence plus where decisions are outstanding. */
function detail(node: InventoryGraphNode) {
  if (node.kind === "item") return [node.state?.label, node.decision && node.decision !== "not_applicable" ? decisionText[node.decision] : ""].filter(Boolean).join(" · ");
  const parts = [hint(node)];
  if (node.review?.unsanctioned) parts.push(`${node.review.unsanctioned} unsanctioned`);
  if (node.review?.authorization_queue) parts.push(`${node.review.authorization_queue} awaiting decision`);
  return parts.join(" · ");
}

export function InventoryMap({ graph, loading, error, filtered, onOpen, onShowAll, onRetry }: {
  graph?: InventoryGraph; loading: boolean; error?: string; filtered: boolean; onOpen: (key: string) => void;
  onShowAll: (node: InventoryGraphNode, parent?: InventoryGraphNode) => void; onRetry: () => void;
}) {
  const root = graph?.root;
  const [expanded, setExpanded] = useState<Set<string> | null>(null);
  const open = useMemo(() => expanded ?? new Set(["estate", ...(root?.children.length === 1 ? [root.children[0].id] : [])]), [expanded, root]);
  const [scale, setScale] = useState(1);
  const layout = useMemo(() => root ? layoutInventoryGraph(root, open) : null, [root, open]);
  function toggle(node: InventoryGraphNode) {
    if (node.kind === "item") { if (node.key) onOpen(node.key); return; }
    const next = new Set(open); if (next.has(node.id)) next.delete(node.id); else next.add(node.id); setExpanded(next);
  }
  return <section aria-label="AI estate map" aria-busy={loading} className={`${styles.stage} !h-[min(640px,calc(100dvh-220px))] min-h-[420px]`}>
    {error ? <div role="alert" className="absolute inset-0 flex items-center justify-center gap-3 p-6 text-sm text-destructive">{error}<button className="underline" onClick={onRetry}>Retry</button></div> : null}
    {!error && !layout ? <p role="status" className="absolute inset-0 flex items-center justify-center text-sm text-muted-foreground">Loading the AI estate map…</p> : null}
    {layout && root && !root.children.length ? <p role="status" className="absolute inset-0 flex items-center justify-center p-6 text-center text-sm text-muted-foreground">{filtered ? "No AI matches the current filters." : "No AI evidence from connected sources yet. This reflects what connected sources report, not proof that no AI is present."}</p> : null}
    {layout && root?.children.length ? <div className="h-full overflow-auto">
      <svg role="group" aria-label="AI by surface and location" width={layout.width * scale} height={layout.height * scale} viewBox={`0 0 ${layout.width} ${layout.height}`} className="block">
        {columns.map((label, index) => <text key={label} x={90 + index * 230} y={24} textAnchor="middle" className={styles.header}>{label}</text>)}
        {layout.links.map(([source, target]) => <path key={target.node.id} className={styles.link} d={`M${source.x + 22},${source.y} C${source.x + 115},${source.y} ${target.x - 115},${target.y} ${target.x - 22},${target.y}`}/>)}
        {layout.placed.map(({ node, parent, x, y }) => {
          const Icon = node.kind === "estate" ? Building2 : node.kind === "surface" ? surfaceIcons[node.surface ?? ""] ?? Bot : node.kind === "location" ? node.location_kind === "device" ? Laptop : node.location_kind === "workload" ? Server : MapPin : surfaceIcons[node.surface ?? ""] ?? Bot;
          const logo = node.kind === "item" ? aiLogo(node.label) : undefined;
          const hidden = (node.more ?? 0) > 0 && open.has(node.id);
          return <g key={node.id} transform={`translate(${x},${y})`} data-map-kind={node.kind}>
            <g role="button" tabIndex={0} aria-expanded={node.kind === "item" ? undefined : open.has(node.id)} aria-label={`${node.label}. ${detail(node)}${node.kind === "item" ? ". Open details" : ""}`} className={styles.node} onClick={() => toggle(node)} onKeyDown={event => activate(event, () => toggle(node))}>
              <title>{`${node.label} — ${detail(node)}`}</title>
              <rect className={styles.tile} style={{ fill: logo ? "white" : colors[node.kind] }} x={-22} y={-22} width={44} height={44} rx={12}/>
              {logo ? <image href={logo} x={-13} y={-13} width={26} height={26} preserveAspectRatio="xMidYMid meet"/> : <Icon x={-10} y={-10} width={20} height={20} className={styles.icon}/>}
              <text y={40} textAnchor="middle" className={styles.label}>{short(node.label)}</text>
              <text y={55} textAnchor="middle" className={styles.hint}>{short(hint(node), 30)}</text>
              {node.kind !== "item" && node.children.length ? <><circle cx={34} cy={0} r={9} className={styles.toggle}/><path d={open.has(node.id) ? "M36,-3 L32,0 L36,3" : "M32,-3 L36,0 L32,3"} fill="none" stroke="currentColor" className="text-muted-foreground" strokeWidth={1.5}/></> : null}
              {node.kind === "item" && node.decision && node.decision !== "not_applicable" ? <circle data-decision={node.decision} cx={19} cy={-21} r={7} className={node.decision === "unsanctioned" ? styles.badge : node.decision === "sanctioned" ? styles.badgePass : styles.badgeQueue}/> : null}
              {node.kind !== "item" && (node.review?.unsanctioned || node.review?.authorization_queue) ? <g aria-hidden="true">
                {node.review?.unsanctioned ? <><rect x={8} y={-32} width={26} height={16} rx={8} className={styles.badge}/><text x={21} y={-20.5} textAnchor="middle" className={styles.badgeText}>{node.review.unsanctioned > 99 ? "99+" : node.review.unsanctioned}</text></> : null}
                {node.review?.authorization_queue ? <><rect x={node.review?.unsanctioned ? -20 : 8} y={-32} width={26} height={16} rx={8} className={styles.badgeQueue}/><text x={node.review?.unsanctioned ? -7 : 21} y={-20.5} textAnchor="middle" className={styles.badgeQueueText}>{node.review.authorization_queue > 99 ? "99+" : node.review.authorization_queue}</text></> : null}
              </g> : null}
            </g>
            {hidden ? <g role="button" tabIndex={0} aria-label={`Show all ${node.count} under ${node.label} in the list`} className={styles.node} transform="translate(48,-12)" onClick={() => onShowAll(node, parent)} onKeyDown={event => activate(event, () => onShowAll(node, parent))}>
              <rect width={96} height={24} rx={8} className={styles.toggle}/><text x={48} y={16} textAnchor="middle" className={styles.hint}>+{node.more} in list</text>
            </g> : null}
          </g>;
        })}
      </svg>
    </div> : null}
    {layout ? <div className={styles.dock} role="group" aria-label="Map controls">
      <button className={styles.control} aria-label="Zoom out" onClick={() => setScale(value => Math.max(.4, value / 1.2))}><Minus className="size-4"/></button>
      <span className="w-10 text-center text-[11px] tabular-nums text-muted-foreground">{Math.round(scale * 100)}%</span>
      <button className={styles.control} aria-label="Zoom in" onClick={() => setScale(value => Math.min(2, value * 1.2))}><Plus className="size-4"/></button>
      <button className={styles.control} aria-label="Expand all branches" title="Expand all branches" onClick={() => root && setExpanded(new Set(collect(root)))}><Expand className="size-4"/></button>
    </div> : null}
    {graph ? <div className="pointer-events-none absolute bottom-4 left-4 right-28 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border border-border bg-card px-3 py-2 text-[11px] text-muted-foreground sm:right-auto">
      <span>{graph.total} AI items · counts are exact; long branches link to the list</span>
      <span className="inline-flex items-center gap-1"><span aria-hidden="true" className="size-2.5 rounded-full bg-[#b91c1c]"/>Unsanctioned</span>
      <span className="inline-flex items-center gap-1"><span aria-hidden="true" className="size-2.5 rounded-full bg-[#f59e0b]"/>Awaiting decision</span>
      <span className="inline-flex items-center gap-1"><span aria-hidden="true" className="size-2.5 rounded-full bg-[#15803d]"/>Sanctioned</span>
    </div> : null}
  </section>;
}

function collect(node: InventoryGraphNode): string[] { return node.kind === "item" ? [] : [node.id, ...node.children.flatMap(collect)]; }
