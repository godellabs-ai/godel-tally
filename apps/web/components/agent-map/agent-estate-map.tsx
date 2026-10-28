"use client";
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from "react";
import { Bot, Boxes, BriefcaseBusiness, Building2, ChevronRight, ChevronsDownUp, ChevronsUpDown, Cloud, Crosshair, Expand, Fingerprint, Globe, Info, Laptop, Maximize, Minus, Plus, Plug, Search, Terminal, UserRound, Wrench } from "lucide-react";
import { agentColumns, agentStats, agentTree, flattenAgentTree, layoutAgentTree, searchAgentPaths, type AgentNode, type AgentPath } from "../../lib/agent-estate";
import { eventPerson, eventStatus } from "../../lib/event-stream";
import { agentLogo, nodeColors } from "./agent-logos";
import styles from "./agent-map.module.css";

const icons = {saas_application: BriefcaseBusiness, saas_seat: Fingerprint, managed_agent_inventory: Bot, identity_application: BriefcaseBusiness, oauth_token: Fingerprint, oauth_application: BriefcaseBusiness, oauth_grant: Fingerprint, organisation: Building2, surface: BriefcaseBusiness, person: UserRound, identity: Fingerprint, device: Laptop, workload: Boxes, agent: Bot, software: Boxes, client: Terminal, process: Terminal, unknown: Bot, mcp: Plug, tool: Wrench, destination: Globe };
const short = (value: string, max = 25) => value.length > max ? `${value.slice(0, max - 1)}…` : value;
const activate = (event: KeyboardEvent, action: () => void) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); action(); } };
export function AgentEstateMap({ paths, loading, onDetails, onReview, renderToolbar, freshness }: { paths: AgentPath[]; loading?: boolean; onDetails: (node: AgentNode) => void; onReview?: (node: AgentNode) => void; renderToolbar: (search: ReactNode) => ReactNode; freshness?: ReactNode }) {
  const [query, setQuery] = useState("");
  const [expanded, setExpanded] = useState(new Set(["estate"]));
  const [limits, setLimits] = useState<Record<string, number>>({});
  const [selectedId, setSelectedId] = useState("estate");
  const [manualCamera, setCamera] = useState<{ x: number; y: number; scale: number } | null>(null);
  const [size, setSize] = useState({ width: 1100, height: 620 });
  const [maximized, setMaximized] = useState(false);
  const [availableHeight, setAvailableHeight] = useState<number>();
  const [notice, setNotice] = useState("");
  const stage = useRef<HTMLDivElement>(null);
  const drag = useRef<{ x: number; y: number; camera: { x: number; y: number; scale: number }; moved: boolean } | null>(null);
  useEffect(() => {
    const element = stage.current; if (!element) return;
    const viewport = element.closest("main");
    const observer = new ResizeObserver(entries => {
      for (const entry of entries) {
        if (entry.target === element) setSize({ width: entry.contentRect.width, height: entry.contentRect.height });
        else setAvailableHeight(Math.max(1, entry.target.clientHeight - 16));
      }
    });
    observer.observe(element); if (viewport) observer.observe(viewport);
    return () => observer.disconnect();
  }, []);
  useLayoutEffect(() => {
    if (!maximized || document.fullscreenElement) return;
    const element = stage.current, viewport = element?.closest("main");
    if (!element || !viewport) return;
    // Scroll once, after the larger stage is laid out. Later selections never move the page.
    const offset = element.getBoundingClientRect().top - viewport.getBoundingClientRect().top - 8;
    if (Math.abs(offset) > 1) viewport.scrollTo({ top: viewport.scrollTop + offset, behavior: "instant" });
  }, [maximized]);
  const filtered = useMemo(() => searchAgentPaths(paths, query), [paths, query]);
  const root = useMemo(() => agentTree(filtered), [filtered]);
  const allNodes = useMemo(() => flattenAgentTree(root), [root]);
  const index = useMemo(() => new Map(allNodes.map(node => [node.id, node])), [allNodes]);
  const open = useMemo(() => query.trim() ? new Set(allNodes.map(node => node.id)) : expanded, [query, expanded, allNodes]);
  const layout = useMemo(() => layoutAgentTree(root, open, limits), [root, open, limits]);
  const selected = index.get(selectedId) ?? root;
  const ancestry: AgentNode[] = [selected];
  for (let parent = selected.parent; parent; parent = index.get(parent)?.parent) { const node = index.get(parent); if (node) ancestry.unshift(node); }
  const activeIds = new Set(ancestry.map(node => node.id));
  const topInset = size.width <= 900 ? 220 : 160;
  const bottomInset = size.width < 640 ? 120 : 90;
  const usableHeight = Math.max(100, size.height - topInset - bottomInset);
  const fitScale = Math.min(1.2, (size.width - 40) / layout.width, usableHeight / layout.height);
  const fittedCamera = { scale: fitScale, x: (size.width - layout.width * fitScale) / 2, y: topInset + (usableHeight - layout.height * fitScale) / 2 };
  const camera = manualCamera ?? fittedCamera;
  const stats = agentStats(filtered);
  function maximize() {
    if (maximized || document.fullscreenElement) return;
    // Freeze the current zoom even when the first selection is a leaf with no layout change.
    setCamera(camera);
    setMaximized(true);
  }
  // Reflow the tree around the clicked node without changing its screen position or scale.
  function anchorLayout(next: ReturnType<typeof layoutAgentTree>, anchorId: string) {
    const before = layout.nodes.find(item => item.node.id === anchorId);
    const after = next.nodes.find(item => item.node.id === anchorId);
    if (before && after) setCamera({ ...camera, x: camera.x + (before.x - after.x) * camera.scale, y: camera.y + (before.y - after.y) * camera.scale });
  }
  function toggle(node: AgentNode) {
    maximize();
    setSelectedId(node.id);
    if (!node.children.length) return;
    const next = new Set(expanded);
    if (next.has(node.id)) next.delete(node.id); else next.add(node.id);
    anchorLayout(layoutAgentTree(root, query.trim() ? open : next, limits), node.id);
    setExpanded(next);
  }
  function showMore(node: AgentNode) {
    maximize();
    const next = { ...limits, [node.id]: (limits[node.id] ?? 12) + 12 };
    anchorLayout(layoutAgentTree(root, open, next), node.id);
    setLimits(next);
  }
  function expandAll() {
    maximize();
    const next = new Set(allNodes.map(node => node.id));
    anchorLayout(layoutAgentTree(root, next, limits), selected.id);
    setExpanded(next);
  }
  function centerNode(node: { x: number; y: number }) {
    setCamera({ scale: camera.scale, x: size.width / 2 - node.x * camera.scale, y: size.height / 2 - node.y * camera.scale });
  }
  function search(value: string) {
    const nextRoot = agentTree(searchAgentPaths(paths, value));
    const nextOpen = value.trim() ? new Set(flattenAgentTree(nextRoot).map(node => node.id)) : expanded;
    const next = layoutAgentTree(nextRoot, nextOpen, limits);
    const term = value.trim().toLocaleLowerCase();
    const match = term ? next.nodes.find(item => item.node.label.toLocaleLowerCase().includes(term)) : undefined;
    centerNode(match ?? next.nodes.find(item => item.node.id === nextRoot.id)!);
    setQuery(value);
  }
  function collapseAll() {
    const nextRoot = agentTree(paths);
    const next = new Set(["estate"]);
    centerNode(layoutAgentTree(nextRoot, next, limits).nodes.find(item => item.node.id === "estate")!);
    setExpanded(next); setSelectedId("estate"); setQuery("");
  }
  function zoom(factor: number) { const scale = Math.max(.08, Math.min(2.5, camera.scale * factor)), ratio = scale / camera.scale; setCamera({ scale, x: size.width / 2 - (size.width / 2 - camera.x) * ratio, y: size.height / 2 - (size.height / 2 - camera.y) * ratio }); }
  function center() { const node = layout.nodes.find(item => item.node.id === selected.id); if (node) centerNode(node); }
  async function details(node: AgentNode) { if (document.fullscreenElement) { try { await document.exitFullscreen(); } catch { setNotice("Exit full screen to inspect this evidence."); return; } } maximize(); onDetails(node); }
  async function fullscreen() { try { if (document.fullscreenElement) await document.exitFullscreen(); else await stage.current?.requestFullscreen(); } catch { setNotice("Full screen is unavailable in this browser."); } }
  return <div className="min-w-0 space-y-3">
    <div ref={stage} className={styles.stage} data-maximized={maximized} style={availableHeight ? { "--agent-map-height": `${availableHeight}px` } as CSSProperties : undefined} role="region" aria-label="Agent estate map">
      <div className={styles.toolbar}>{renderToolbar(<label className="relative min-w-0 flex-1 sm:w-72"><Search className="absolute left-3 top-2.5 size-3.5 text-muted-foreground"/><input aria-label="Search loaded agent map" disabled={!paths.length} maxLength={256} placeholder="Find a person, identity, agent, device…" value={query} onChange={event => search(event.target.value)} className="h-9 w-full rounded-lg border border-border bg-card pl-9 pr-3 text-xs outline-primary"/></label>)}</div>
      {freshness ? <div className={styles.freshness}>{freshness}</div> : null}
      <svg className={styles.canvas} aria-label="Expandable agent relationships" onPointerDown={event => { if ((event.target as Element).closest('[role="button"]') || event.button !== 0) return; event.currentTarget.setPointerCapture(event.pointerId); drag.current = { x: event.clientX, y: event.clientY, camera, moved: false }; }} onPointerMove={event => { const start = drag.current; if (start) { const dx = event.clientX - start.x, dy = event.clientY - start.y; if (Math.abs(dx) + Math.abs(dy) > 3) start.moved = true; if (start.moved) setCamera({ ...start.camera, x: start.camera.x + dx, y: start.camera.y + dy }); } }} onPointerUp={() => { drag.current = null; }} onPointerCancel={() => { drag.current = null; }} onWheel={event => { if (event.ctrlKey || event.metaKey) zoom(event.deltaY < 0 ? 1.1 : 1 / 1.1); }}>
        <g transform={`translate(${camera.x},${camera.y}) scale(${camera.scale})`}>
          {agentColumns(layout.nodes).map(column => <text key={column.x} x={column.x} y={28} textAnchor="middle" className={styles.header}>{column.labels.map((label, index) => <tspan key={label} x={column.x} dy={index ? 12 : 0}>{label}</tspan>)}</text>)}
          {layout.links.map(({ source, target }) => <path key={target.node.id} data-agent-link={`${source.node.label} → ${target.node.label}`} className={`${styles.link} ${activeIds.has(target.node.id) ? styles.activeLink : ""} ${target.node.associated ? styles.associatedLink : ""}`} d={`M${source.x + 21},${source.y} C${source.x + 102},${source.y} ${target.x - 102},${target.y} ${target.x - 22},${target.y}`}/>)}
          {layout.nodes.map(({ node, x, y, hidden }) => {
            const Icon = node.label === "Cloud" ? Cloud : node.label === "SaaS" ? Boxes : icons[node.kind];
            const logo = agentLogo(node);
            const unsanctioned = node.paths.filter(path => eventStatus(path.row) === "unsanctioned").length;
            const forReview = node.paths.filter(path => eventStatus(path.row) === "authorization_queue").length;
            const reviewLabel = node.kind === "person" && node.paths.every(path => eventPerson(path.row.event) === node.label) ? `Authorization Queue for ${node.label}` : `Authorization Queue (all activity) · ${node.label}`;
            return <g key={node.id} transform={`translate(${x},${y})`} data-agent-kind={node.kind}>
              <title>{`${node.label} — ${node.hint}`}</title><desc id={`${node.id}-description`}>{`${node.label}. ${node.hint}. ${node.paths.length} source events.`}</desc>
              <g role="button" tabIndex={0} aria-labelledby={`${node.id}-label ${node.id}-hint${unsanctioned ? ` ${node.id}-badge` : ""}`} aria-describedby={`${node.id}-description`} aria-expanded={node.children.length ? open.has(node.id) : undefined} className={`${styles.node} ${selected.id === node.id ? styles.selected : ""}`} onClick={() => toggle(node)} onKeyDown={event => activate(event, () => toggle(node))}>
                <rect className={styles.tile} style={{ fill: logo ? "white" : nodeColors[node.kind] }} x={-21} y={-21} width={42} height={42} rx={node.kind === "person" ? 21 : 12}/>{logo ? <image href={logo} x={-13} y={-13} width={26} height={26} preserveAspectRatio="xMidYMid meet"/> : <Icon x={-10} y={-10} width={20} height={20} className={styles.icon}/>}
                <text id={`${node.id}-label`} y={40} textAnchor="middle" className={styles.label}>{`${short(node.label)} `}</text><text id={`${node.id}-hint`} y={55} textAnchor="middle" className={styles.hint}>{`${short(node.hint, 32)} `}</text>
                {node.children.length ? <><circle cx={34} cy={0} r={9} className={styles.toggle}/><path d={open.has(node.id) ? "M36,-3 L32,0 L36,3" : "M32,-3 L36,0 L32,3"} fill="none" stroke="currentColor" className="text-muted-foreground" strokeWidth={1.5}/></> : null}
                {unsanctioned ? <><circle cx={19} cy={-21} r={10} className={styles.badge}/><text id={`${node.id}-badge`} x={19} y={-17} textAnchor="middle" className={styles.badgeText}>{unsanctioned > 99 ? "99+" : unsanctioned}</text></> : null}
              </g>
              {forReview && onReview ? <g role="button" tabIndex={0} aria-label={`${reviewLabel} (${forReview} loaded)`} className={styles.review} transform="translate(24,-35)" onClick={() => onReview(node)} onKeyDown={event => activate(event, () => onReview(node))}>
                <title>{reviewLabel}. Counts cover loaded events.</title><rect width={156} height={22} rx={11}/><text x={78} y={15} textAnchor="middle">{forReview} Authorization Queue →</text>
              </g> : null}
              {selected.id === node.id ? <g role="button" tabIndex={0} aria-label={`Details for ${node.label}`} className={styles.node} transform="translate(-32,64)" onClick={() => void details(node)} onKeyDown={event => activate(event, () => void details(node))}><rect width={64} height={20} rx={10} className={styles.toggle}/><text x={32} y={14} textAnchor="middle" className={styles.hint}>Details →</text></g> : null}
              {hidden > 0 ? <g role="button" tabIndex={0} aria-label={`Show ${Math.min(hidden, 12)} more under ${node.label}`} className={styles.node} transform="translate(52,-12)" onClick={() => showMore(node)} onKeyDown={event => activate(event, () => showMore(node))}><rect width={86} height={24} rx={8} className={styles.toggle}/><text x={43} y={16} textAnchor="middle" className={styles.hint}>+{hidden} more</text></g> : null}
            </g>;
          })}
        </g>
      </svg>
      <nav className={styles.breadcrumb} aria-label="Map selection">{ancestry.map((node, index) => <span key={node.id} className="flex items-center gap-1">{index > 0 ? <ChevronRight className="size-3 text-muted-foreground"/> : null}<button className={styles.crumb} onClick={() => { setSelectedId(node.id); void details(node); }} title={node.label}>{node.label}</button></span>)}</nav>
      {!filtered.length ? <div className="pointer-events-none absolute inset-0 flex items-center justify-center bg-card/80"><p className="px-6 text-center text-sm text-muted-foreground">{loading ? "Loading event and identity evidence…" : query ? "No matching paths in the loaded evidence." : "No retained agent or AI service evidence yet."}</p></div> : null}
      <details className={styles.summary}><summary className="flex cursor-pointer items-center gap-2 font-medium"><Info className="size-3.5 text-primary"/>{stats.agents} agents · {stats.devices} devices · {stats.events} events</summary><div className="mt-3 grid grid-cols-2 gap-x-5 gap-y-2 text-muted-foreground"><span>{stats.people} source-reported identities</span><span>{stats.destinations} destinations</span><span>{stats.unknown} events without an agent</span><span>{stats.unsanctioned} unsanctioned events</span><p className="col-span-2 max-w-80 leading-relaxed">Counts cover loaded evidence. Amber Authorization Queue badges open pending activity below; red badges mark unsanctioned events. Dashed paths show identity associations, not request attribution.</p></div></details>
      <div className={styles.dock} role="group" aria-label="Map controls">
        <button className={styles.control} disabled={!paths.length} aria-label="Zoom out" onClick={() => zoom(1 / 1.25)}><Minus className="size-4"/></button><span className="w-10 text-center text-[11px] tabular-nums text-muted-foreground">{Math.round(camera.scale * 100)}%</span><button className={styles.control} disabled={!paths.length} aria-label="Zoom in" onClick={() => zoom(1.25)}><Plus className="size-4"/></button>
        <button className={styles.control} disabled={!paths.length} aria-label="Fit map" title="Fit map" onClick={() => setCamera(fittedCamera)}><Expand className="size-4"/></button><button className={styles.control} disabled={!paths.length} aria-label="Center selection" title="Center selection" onClick={center}><Crosshair className="size-4"/></button>
        <button className={styles.control} disabled={!paths.length} aria-label="Expand all branches" title="Expand all branches" onClick={expandAll}><ChevronsUpDown className="size-4"/></button><button className={styles.control} disabled={!paths.length} aria-label="Collapse to surfaces" title="Collapse to surfaces" onClick={collapseAll}><ChevronsDownUp className="size-4"/></button><button className={styles.control} disabled={!paths.length} aria-label="Toggle full screen" title="Full screen" onClick={() => void fullscreen()}><Maximize className="size-4"/></button>
      </div>
      <span role="status" className="sr-only">{notice || `${stats.events} events in the loaded map`}</span>
    </div>
  </div>;
}
