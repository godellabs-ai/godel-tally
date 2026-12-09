"use client";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { select, type Selection } from "d3-selection";
import { zoom as d3zoom, zoomIdentity, zoomTransform, type ZoomBehavior, type ZoomTransform } from "d3-zoom";
import { hierarchy, tree, type HierarchyPointLink, type HierarchyPointNode } from "d3-hierarchy";
import { easeCubicInOut, easeCubicOut } from "d3-ease";
import "d3-transition";
import type { InventoryFacet, InventoryGraphNode } from "../../lib/ai-inventory";
import { aiLogo } from "../ai-inventory/inventory-list";
import Link from "next/link";
import { primaryItems, adminItems } from "../sidebar";
import { useCurrentUser } from "../../lib/current-user";
import styles from "./estate-map.module.css";

/* Geometry, motion and level-of-detail rules follow the AI Estate Map reference: small icon nodes on a fixed column
   pitch, S-curve edges, 550ms cubic-out transitions, a 20-200% camera and three levels of detail. */
export const TILE = 38, W = 136, H = TILE, SEL_GAP = 40, DUR = 550, PITCH_X = 104, PITCH_Y = W + 64;
const ICON = {
  org: "M3 21h18M5 21V7l7-4 7 4v14M9 9h1M14 9h1M9 13h1M14 13h1M9 17h1M14 17h1",
  cloud: "M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9z",
  saas: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z",
  laptop: "M5 5h14v10H5zM2 19h20",
  agent: "M12 8V4H8M4 12a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2zM2 14h2M20 14h2M15 13v2M9 13v2",
  mcp: "M9 2v6M15 2v6M6 8h12v4a6 6 0 0 1-12 0zM12 18v4",
  internet: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18",
  model: "M7 7h10v10H7zM10 2v3M14 2v3M10 19v3M14 19v3M2 10h3M2 14h3M19 10h3M19 14h3",
  api: "M10 14a4 4 0 0 0 5.66 0l3-3a4 4 0 0 0-5.66-5.66l-1 1M14 10a4 4 0 0 0-5.66 0l-3 3a4 4 0 0 0 5.66 5.66l1-1",
  more: "M5 12h.01M12 12h.01M19 12h.01",
  pin: "M12 21s-7-6.2-7-11a7 7 0 0 1 14 0c0 4.8-7 11-7 11zM12 12a2 2 0 1 0 0-4 2 2 0 0 0 0 4z",
  stack: "M12 3l9 5-9 5-9-5 9-5zM3 13l9 5 9-5M3 17.5l9 5 9-5",
  window: "M3 5h18v14H3zM3 9h18M6.5 7h.01M9.5 7h.01",
} as const;
export const SURFACE_ICON: Record<string, string> = { device_app: ICON.laptop, agent: ICON.agent, network: ICON.internet, saas_app: ICON.saas, oauth_app: ICON.api, managed_agent: ICON.agent, cloud_resource: ICON.cloud, mcp: ICON.mcp, local_model: ICON.model };
/** Coding agents, MCP servers, Models, Browsers, Framework agents and AI apps: the surfaces AI is grouped under. */
export const CATEGORY_ICON: Record<string, string> = { coding: ICON.agent, mcp: ICON.mcp, models: ICON.model, browser: ICON.window, framework: ICON.cloud, apps: ICON.saas };
const TINT = { estate: "#6366f1", category: "#10b981", device: "#64748b", workload: "#1687c8", location: "#0c9b8e", item: "#0c9b8e" };
const DECISION = { unsanctioned: "#d93b4c", authorization_queue: "#c87513", sanctioned: "#10b981" } as const;
const HEAD_LABEL: Record<string, string> = { estate: "AI estate", category: "Surface", location: "Location", item: "AI" };
const HEAD_COLOR: Record<string, string> = { estate: "#6366f1", category: "#10b981", location: "#0c9b8e", item: "#0c9b8e" };
const DETAILS = "M-1.5 -3.5L2 0L-1.5 3.5";

export const nodeIcon = (node: InventoryGraphNode) => node.kind === "estate" ? ICON.org
  : node.kind === "category" ? CATEGORY_ICON[node.category ?? ""] ?? ICON.stack
  : node.kind === "location" ? node.location_kind === "device" ? ICON.laptop : node.location_kind === "workload" ? ICON.cloud : ICON.pin
  : SURFACE_ICON[node.surface ?? ""] ?? ICON.agent;
export const nodeTint = (node: InventoryGraphNode) => node.kind === "estate" ? TINT.estate : node.kind === "category" ? TINT.category
  : node.kind === "location" ? node.location_kind === "device" ? TINT.device : node.location_kind === "workload" ? TINT.workload : TINT.location : TINT.item;

const decisionText = { sanctioned: "Sanctioned", unsanctioned: "Unsanctioned", authorization_queue: "Awaiting decision" } as const;
export function nodeHint(node: InventoryGraphNode) {
  if (node.kind === "item") return node.state?.label ?? "";
  const count = node.count ?? 0;
  return `${count.toLocaleString("en-US")} AI ${count === 1 ? "item" : "items"}`;
}
/** Spoken and tooltip detail: evidence plus where decisions are outstanding. */
export function nodeDetail(node: InventoryGraphNode) {
  if (node.kind === "item") return [node.state?.label, node.decision && node.decision !== "not_applicable" ? decisionText[node.decision] : ""].filter(Boolean).join(" · ");
  const parts = [nodeHint(node)];
  if (node.review?.unsanctioned) parts.push(`${node.review.unsanctioned} unsanctioned`);
  if (node.review?.authorization_queue) parts.push(`${node.review.authorization_queue} awaiting decision`);
  return parts.join(" · ");
}

/** A long branch shows its riskiest cards and ends in a search card that stands for the rest. */
export interface StubInfo { owner: InventoryGraphNode; list: InventoryGraphNode[]; left: number; more: number; noun: string }
interface MNode { id: string; node: InventoryGraphNode; parent?: InventoryGraphNode; stub?: StubInfo; children?: MNode[] }
export const LIMIT = 5;
const NOUN: Record<string, string> = { category: "surfaces", location: "locations", item: "AI items" };
const riskScore = (n: InventoryGraphNode) => n.kind === "item"
  ? [n.decision === "unsanctioned" ? 1 : 0, n.decision === "authorization_queue" ? 1 : 0, 1]
  : [n.review?.unsanctioned ?? 0, n.review?.authorization_queue ?? 0, n.count ?? 0];
export function byRisk(a: InventoryGraphNode, b: InventoryGraphNode) {
  const x = riskScore(a), y = riskScore(b);
  return (y[0] - x[0]) || (y[1] - x[1]) || (y[2] - x[2]) || a.label.localeCompare(b.label);
}
type HNode = HierarchyPointNode<MNode>;
const curve = (x1: number, y1: number, x2: number, y2: number) => { const k = (x2 - x1) * 0.5; return `M${x1},${y1}C${x1 + k},${y1} ${x2 - k},${y2} ${x2},${y2}`; };
const compact = (n: number) => n < 1000 ? String(n) : n < 10000 ? `${(n / 1000).toFixed(1).replace(/\.0$/, "")}k` : `${Math.round(n / 1000)}k`;
const cut = (text: string, max: number) => text.length > max ? `${text.slice(0, max - 1)}…` : text;

function build(node: InventoryGraphNode, open: Set<string>, picks: Record<string, string>, parent?: InventoryGraphNode): MNode {
  if (node.kind === "item" || !open.has(node.id)) return { id: node.id, node, parent };
  const long = node.children.length > LIMIT + 1;
  const list = long ? [...node.children].sort(byRisk) : node.children;
  let shown = long ? list.slice(0, LIMIT) : list;
  // A card chosen from search takes the last slot so it is always on the map.
  const pick = long ? list.findIndex(child => child.id === picks[node.id]) : -1;
  if (pick >= LIMIT) shown = [...list.slice(0, LIMIT - 1), list[pick]];
  const more = node.more ?? 0, left = list.length - shown.length;
  const children: MNode[] = shown.map(child => build(child, open, picks, node));
  if (left > 0 || more > 0) children.push({ id: `${node.id}#more`, node, parent, stub: { owner: node, list, left: left + more, more, noun: NOUN[list[0]?.kind ?? "item"] ?? "AI items" } });
  return { id: node.id, node, parent, children };
}
const ancestorsOf = (node: HNode) => new Set(node.ancestors().map(item => item.data.id));

export interface EstateMapHandlers {
  onGroup: (node: InventoryGraphNode, parent: InventoryGraphNode | undefined, selected: boolean) => void;
  onToggle: (node: InventoryGraphNode, parent: InventoryGraphNode | undefined) => void;
  onItem: (node: InventoryGraphNode) => void;
  onShowAll: (node: InventoryGraphNode, parent?: InventoryGraphNode) => void;
  onPick: (owner: InventoryGraphNode, child: InventoryGraphNode) => void;
  onDetails: (node: InventoryGraphNode, parent?: InventoryGraphNode) => void;
  onExpandAll: () => void;
  onCollapseAll: () => void;
}
export interface EstateMapSummary { total: number; categories: InventoryFacet[]; activeCategories: string[]; onCategories: (categories: string[]) => void }

type Live = { current: { handlers: EstateMapHandlers; selected: string | null; openFinder: (id: string) => void } };
function drawNode(g: Selection<SVGGElement, unknown, null, undefined>, d: HNode, isSel: boolean, isOpen: boolean, live: Live) {
  g.selectAll("*").remove();
  const { node, stub, parent } = d.data, cx = W / 2;
  const isItem = node.kind === "item" && !stub, group = !isItem && !stub;
  const logo = isItem ? aiLogo(node.label) : undefined;
  const tint = nodeTint(node);
  g.classed("stub", Boolean(stub)).classed("has-logo", Boolean(logo)).classed("expo", isItem && node.decision === "unsanctioned");
  g.attr("data-map-kind", stub ? "more" : node.kind).attr("data-type", node.kind);
  if (isItem && node.decision) g.attr("data-decision", node.decision); else g.attr("data-decision", null);
  g.attr("aria-label", stub ? `Search all ${stub.list.length} ${stub.noun}${stub.more ? `, ${stub.more} more in the list` : ""}`
    : `${node.full ?? node.label}. ${nodeDetail(node)}`);
  if (group) g.attr("aria-expanded", node.children.length ? isOpen : null); else g.attr("aria-expanded", null);
  g.append("title").text(stub ? `Search all ${stub.list.length} ${stub.noun}` : `${node.full ?? node.label} — ${nodeDetail(node)}${node.note ? `. ${node.note}` : ""}`);
  g.append("rect").attr("class", "hit").attr("x", 0).attr("y", -4).attr("width", W).attr("height", TILE + 40);
  if (stub) {
    const f = g.append("g").attr("class", "sfield");
    f.append("rect").attr("x", 2).attr("y", 4).attr("width", W - 4).attr("height", 28).attr("rx", 14);
    f.append("path").attr("d", "M21 21l-4.3-4.3M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14z").attr("transform", "translate(12,11) scale(0.55)");
    f.append("text").attr("x", 30).attr("y", 18).text(`Search ${stub.list.length}…`);
    f.append("text").attr("class", "cnt2").attr("x", W - 12).attr("y", 18).text(`+${stub.left}`);
    return;
  }
  const tile = g.append("rect").attr("class", "itile").attr("x", cx - TILE / 2).attr("y", 0).attr("width", TILE).attr("height", TILE).attr("rx", 12).style("--t", tint);
  if (logo) {
    g.append("image").attr("class", "node-logo").attr("href", logo).attr("x", cx - 12).attr("y", (TILE - 24) / 2).attr("width", 24).attr("height", 24).attr("preserveAspectRatio", "xMidYMid meet");
  } else {
    tile.style("fill", tint);
    g.append("g").attr("transform", `translate(${cx - 9},${TILE / 2 - 9}) scale(0.75)`).append("path").attr("class", "ic").attr("d", nodeIcon(node)).style("stroke-width", 2);
  }
  const label = node.label;
  g.append("text").attr("class", "nm").attr("x", cx).attr("y", TILE + 16).attr("text-anchor", "middle").text(cut(label, 20));
  const sb = g.append("text").attr("class", "sb").attr("x", cx).attr("y", TILE + 30).attr("text-anchor", "middle");
  if (isItem) { sb.text(cut(nodeHint(node), 26)); if (node.decision === "unsanctioned") sb.style("fill", "var(--m-risk)"); else if (node.decision === "authorization_queue") sb.style("fill", "var(--m-warn)"); }
  else sb.text(nodeHint(node));
  // Decisions: a group's counts hang off the top corners of its tile as pills, so numbers never overlap the icon.
  const pill = (side: "l" | "r", n: number, cls: "xb" | "qb", title: string) => {
    const text = compact(n), w = Math.max(18, 9 + text.length * 6.3), x = side === "r" ? cx + TILE / 2 - 7 : cx - TILE / 2 + 7 - w;
    const b = g.append("g").attr("class", cls);
    b.append("rect").attr("x", x).attr("y", -8).attr("width", w).attr("height", 16).attr("rx", 8);
    b.append("text").attr("x", x + w / 2).attr("y", 0.5).text(text);
    b.append("title").text(title);
  };
  if (group) {
    const u = node.review?.unsanctioned ?? 0, q = node.review?.authorization_queue ?? 0;
    if (u) pill("r", u, "xb", `${u.toLocaleString("en-US")} unsanctioned`);
    if (q) pill("l", q, "qb", `${q.toLocaleString("en-US")} awaiting decision`);
  } else if (isItem && node.decision && node.decision !== "not_applicable") {
    g.append("circle").attr("cx", cx + TILE / 2 - 2).attr("cy", 2).attr("r", 6).attr("data-decision", node.decision).style("fill", DECISION[node.decision]).style("stroke", "var(--m-ink)").style("stroke-width", 2);
  }
  if (group && node.children.length) {
    const tx = cx + TILE / 2 + 13;
    g.append("circle").attr("class", "tog").attr("cx", tx).attr("cy", TILE / 2).attr("r", 9).on("click", (e: Event) => { e.stopPropagation(); live.current.handlers.onToggle(node, parent); }).append("title").text(isOpen ? "Collapse" : "Expand");
    g.append("path").attr("class", "chev").attr("d", isOpen ? "M1.6 -3.4L-1.8 0L1.6 3.4" : "M-1.4 -3.4L2 0L-1.4 3.4").attr("transform", `translate(${tx},${TILE / 2})`);
  }
  if (isSel && !stub) {
    const pw = 76, py = TILE + (group ? 54 : 42);
    const b = g.append("g").attr("class", "dbtn").attr("role", "button").attr("aria-label", `Details for ${node.label}`).attr("transform", `translate(${cx - pw / 2},${py})`)
      .on("click", (e: Event) => { e.stopPropagation(); live.current.handlers.onDetails(node, parent); });
    b.append("rect").attr("width", pw).attr("height", 24).attr("rx", 8);
    b.append("text").attr("x", 14).attr("y", 12).text("Details");
    b.append("path").attr("d", DETAILS).attr("transform", `translate(${pw - 16},12)`);
  }
}
function activate(d: HNode, live: Live) {
  const { node, parent } = d.data, h = live.current.handlers;
  if (d.data.stub) live.current.openFinder(d.data.id);
  else if (node.kind === "item") h.onItem(node);
  else h.onGroup(node, parent, live.current.selected === d.data.id);
}


const Icon = ({ d, size = 16, sw = 2 }: { d: string; size?: number; sw?: number }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={d}/></svg>;

/** The canvas: a D3 tree of the estate with camera, level-of-detail, summary drawer and zoom controls. */
/** The sidebar is not part of a full-screen canvas, so full screen carries its own menu to move around Tally. */
function FullscreenMenu({ onLeave }: { onLeave: () => void }) {
  const [open, setOpen] = useState(false);
  const user = useCurrentUser();
  const items = user?.role === "admin" ? [...primaryItems, ...adminItems] : primaryItems;
  return <div className={styles.fsmenu} data-finder>
    <button type="button" aria-label="Menu" aria-expanded={open} title="Menu" onClick={() => setOpen(value => !value)}><Icon d="M4 6h16M4 12h16M4 18h16" size={18} sw={2}/></button>
    {open ? <nav aria-label="Tally pages">
      {items.map(([label, href, Item]) => <Link key={href} href={href} onClick={onLeave}><Item aria-hidden="true" className="size-4"/>{label}</Link>)}
    </nav> : null}
  </div>;
}

export function EstateMapStage({ root, open, picks, selected, focus, summary, handlers, busy, children }: {
  busy?: boolean; root: InventoryGraphNode; open: Set<string>; picks: Record<string, string>; selected: string | null; focus: { id: string; n: number } | null;
  summary: EstateMapSummary; handlers: EstateMapHandlers; children?: ReactNode;
}) {
  const stageRef = useRef<HTMLElement>(null), svgRef = useRef<SVGSVGElement>(null);
  const layers = useRef<{ root: Selection<SVGGElement, unknown, null, undefined>; link: Selection<SVGGElement, unknown, null, undefined>; node: Selection<SVGGElement, unknown, null, undefined> } | null>(null);
  const zoomRef = useRef<ZoomBehavior<SVGSVGElement, unknown> | null>(null);
  const nodesRef = useRef<HNode[]>([]), pos = useRef(new Map<string, { x: number; y: number }>());
  const live = useRef<Live["current"]>({ handlers, selected, openFinder: () => {} });
  useEffect(() => { live.current.handlers = handlers; live.current.selected = selected; });
  const fitted = useRef(false);
  const [cam, setCam] = useState({ x: 0, y: 0, k: 1, w: 4000, h: 600 });
  const [cols, setCols] = useState<Array<{ y: number; kinds: string[] }>>([]);
  const [fullscreen, setFullscreen] = useState(false);
  const [pinned, setPinned] = useState(false);
  const finderRef = useRef<HTMLDivElement>(null);
  const [finder, setFinder] = useState<{ stub: StubInfo; x: number; y: number; q: string } | null>(null);
  const duration = useCallback(() => typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ? 0 : DUR, []);

  const applyCamera = useCallback((t: ZoomTransform) => {
    const el = svgRef.current; if (!el) return;
    const lod = t.k < 0.34 ? "far" : t.k < 0.6 ? "mid" : "near";
    if (el.dataset.lod !== lod) el.dataset.lod = lod;
    let gs = 26 * t.k; if (!(gs > 0.5)) gs = 26; while (gs < 12) gs *= 2;
    el.style.setProperty("--gs", `${gs}px`); el.style.setProperty("--gx", `${t.x}px`); el.style.setProperty("--gy", `${t.y}px`);
    setCam({ x: t.x, y: t.y, k: t.k, w: stageRef.current?.clientWidth ?? 4000, h: stageRef.current?.clientHeight ?? 600 });
  }, []);

  const centerOn = useCallback((d: HNode, k0 = 0.85) => {
    const el = svgRef.current, z = zoomRef.current; if (!el || !z) return;
    const box = el.getBoundingClientRect(), k = Math.max(zoomTransform(el).k, k0);
    select(el).transition().duration(duration() ? 700 : 0).ease(easeCubicInOut)
      .call(z.transform, zoomIdentity.translate(box.width * 0.32 - (d.y + W / 2) * k, box.height / 2 - d.x * k).scale(k));
  }, [duration]);

  const fit = useCallback(() => {
    const el = svgRef.current, z = zoomRef.current, nodes = nodesRef.current; if (!el || !z || !nodes.length) return;
    const box = el.getBoundingClientRect();
    const x0 = Math.min(...nodes.map(d => d.x)) - H, x1 = Math.max(...nodes.map(d => d.x)) + H + 40;
    const y0 = Math.min(...nodes.map(d => d.y)) - 40, y1 = Math.max(...nodes.map(d => d.y)) + W + 40;
    const availW = box.width - 40, availH = box.height - 130;
    let k = Math.min(1.1, availW / (y1 - y0), availH / (x1 - x0));
    k = Number.isFinite(k) ? Math.max(0.2, k) : 1;
    select(el).transition().duration(duration() ? 700 : 0).call(z.transform, zoomIdentity.translate(20 + (availW - (y1 - y0) * k) / 2 - y0 * k, 72 + (availH - (x1 - x0) * k) / 2 - x0 * k).scale(k));
  }, [duration]);

  // Camera: drag pans, wheel pans, Ctrl/⌘ + wheel or pinch zooms at the cursor; + / − zoom and 0 fits.
  useEffect(() => {
    const el = svgRef.current; if (!el) return;
    const svg = select(el), rootG = svg.append("g");
    layers.current = { root: rootG, link: rootG.append("g"), node: rootG.append("g") };
    const z = d3zoom<SVGSVGElement, unknown>().scaleExtent([0.2, 2]).clickDistance(4)
      .filter(e => e.type !== "wheel" && e.type !== "dblclick" && (!e.button || e.type === "touchstart"))
      .on("zoom", e => { rootG.attr("transform", e.transform.toString()); applyCamera(e.transform); })
      .on("start.drag", e => { if (e.sourceEvent && /mouse|pointer/.test(e.sourceEvent.type)) el.setAttribute("data-dragging", ""); })
      .on("end.drag", () => el.removeAttribute("data-dragging"));
    zoomRef.current = z;
    svg.call(z).on("dblclick.zoom", null);
    const wheel = (e: WheelEvent) => {
      e.preventDefault(); svg.interrupt();
      const t = zoomTransform(el), r = el.getBoundingClientRect();
      if (e.ctrlKey || e.metaKey) {
        const k = Math.max(0.2, Math.min(2, t.k * Math.exp(-e.deltaY * 0.0045))), px = e.clientX - r.left, py = e.clientY - r.top;
        svg.call(z.transform, zoomIdentity.translate(px - (px - t.x) * k / t.k, py - (py - t.y) * k / t.k).scale(k)); return;
      }
      const unit = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? r.height : 1, side = e.shiftKey && !e.deltaX;
      svg.call(z.transform, zoomIdentity.translate(t.x - (side ? e.deltaY : e.deltaX) * unit, t.y - (side ? 0 : e.deltaY) * unit).scale(t.k));
    };
    el.addEventListener("wheel", wheel, { passive: false });
    const keys = (e: KeyboardEvent) => {
      const active = document.activeElement as HTMLElement | null;
      if (e.ctrlKey || e.metaKey || e.altKey || /INPUT|SELECT|TEXTAREA/.test(active?.tagName ?? "") || active?.isContentEditable || document.querySelector('[role="dialog"]')) return;
      if (e.key === "+" || e.key === "=") { e.preventDefault(); svg.transition().duration(250).call(z.scaleBy, 1.25); }
      else if (e.key === "-" || e.key === "_") { e.preventDefault(); svg.transition().duration(250).call(z.scaleBy, 0.8); }
      else if (e.key === "0") { e.preventDefault(); fit(); }
    };
    document.addEventListener("keydown", keys);
    const fs = () => setFullscreen(document.fullscreenElement === stageRef.current);
    document.addEventListener("fullscreenchange", fs);
    return () => {
      el.removeEventListener("wheel", wheel); document.removeEventListener("keydown", keys); document.removeEventListener("fullscreenchange", fs);
      svg.on(".zoom", null).interrupt(); rootG.remove(); layers.current = null; zoomRef.current = null; fitted.current = false;
    };
  }, [applyCamera, fit]);

  // Layout and draw: nodes enter from their parent and settle, edges grow outward, exits fade.
  useEffect(() => {
    const L = layers.current; if (!L) return;
    const dur = duration();
    const h = hierarchy(build(root, open, picks), d => d.children);
    tree<MNode>().nodeSize([PITCH_X, PITCH_Y]).separation((a, b) => a.parent === b.parent ? 1 : 1.15)(h);
    const all = h.descendants() as HNode[];
    const sel = all.find(d => d.data.id === selected && !d.data.stub);
    if (sel && sel.depth > 0) all.filter(d => d.depth === sel.depth && d.x > sel.x + 1).forEach(d => d.descendants().forEach(n => { n.x += SEL_GAP; }));
    nodesRef.current = all;
    const hot = sel ? ancestorsOf(sel) : new Set<string>();
    const startOf = (d: HNode) => (d.parent && pos.current.get(d.parent.data.id)) || (d.parent ? { x: d.parent.x, y: d.parent.y } : { x: d.x, y: d.y });
    const ease = easeCubicOut;
    const lk = (s: { x: number; y: number }, t: { x: number; y: number }) => curve(s.y + W / 2 + TILE / 2 + 22, s.x, t.y + W / 2 - TILE / 2 - 1, t.x);
    const T = <S extends Selection<any, any, any, any>>(s: S) => s.transition().duration(dur).ease(ease); // eslint-disable-line @typescript-eslint/no-explicit-any

    L.link.selectAll<SVGPathElement, HierarchyPointLink<MNode>>("path.link").data(h.links() as HierarchyPointLink<MNode>[], l => l.target.data.id).join(
      enter => enter.append("path").attr("class", "link").attr("opacity", 0).attr("d", l => { const p = startOf(l.target as HNode); return lk(p, { x: p.x, y: p.y }); }),
      update => update,
      exit => T(exit).attr("opacity", 0).remove(),
    ).each(function (l) {
      const t = l.target.data, node = t.node; let stroke = "var(--m-link)", width = 2.2;
      if (hot.has(t.id)) { stroke = "#7057d9"; width = 2.8; }
      else if (!t.stub && node.kind === "item" && node.decision && node.decision !== "not_applicable") { stroke = DECISION[node.decision]; width = 2.5; }
      select(this).classed("pgl", Boolean(t.stub)).style("stroke", stroke).style("stroke-width", width);
    }).call(s => T(s).attr("opacity", 1).attr("d", l => lk(l.source as HNode, l.target as HNode)));

    const open1 = (d: HNode) => Boolean(d.data.node.children.length) && d.data.node.kind !== "item" && open.has(d.data.id);
    L.node.selectAll<SVGGElement, HNode>("g.node").data(all, d => d.data.id).join(
      enter => enter.append("g").attr("class", "node").attr("tabindex", 0).attr("role", "button").attr("opacity", 0)
        .attr("transform", d => { const p = startOf(d); return `translate(${p.y},${p.x - H / 2})`; }),
      update => update,
      exit => T(exit.attr("pointer-events", "none")).attr("opacity", 0).remove(),
    ).attr("pointer-events", null).each(function (d) {
      const n = d.data.node, isSel = d.data.id === selected, isOpen = open1(d);
      const sig = [d.data.id, isSel, isOpen, n.label, n.full, n.count, n.more, n.decision, n.state?.label, n.review?.unsanctioned, n.review?.authorization_queue, n.children.length, d.data.stub?.left, d.data.stub?.list.length].join("|");
      const g = select(this);
      if (g.attr("data-sig") === sig) return;
      g.attr("data-sig", sig);
      drawNode(g, d, isSel, isOpen, live);
    })
      .classed("sel", d => d.data.id === selected)
      .on("click", (e: Event, d) => { e.stopPropagation(); activate(d, live); })
      .on("keydown", (e: KeyboardEvent, d) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); e.stopPropagation(); activate(d, live); } })
      .call(s => T(s).attr("opacity", 1).attr("transform", d => `translate(${d.y},${d.x - H / 2})`));
    all.forEach(d => pos.current.set(d.data.id, { x: d.x, y: d.y }));

    const byDepth = new Map<number, { y: number; kinds: Set<string> }>();
    all.forEach(d => { if (d.data.stub) return; const v = byDepth.get(d.depth) ?? { y: d.y, kinds: new Set<string>() }; v.kinds.add(d.data.node.kind); byDepth.set(d.depth, v); });
    setCols([...byDepth.entries()].sort((a, b) => a[0] - b[0]).map(([, v]) => ({ y: v.y, kinds: [...v.kinds] })));
    if (!fitted.current && all.length > 1) { fitted.current = true; window.setTimeout(fit, 60); }
  }, [root, open, picks, selected, duration, fit]);

  // After a click the camera follows only when the node sits near an edge, keeps the current zoom, and moves with the
  // layout (same duration and easing), so the tree settles in one motion instead of two.
  useEffect(() => {
    if (!focus) return;
    const el = svgRef.current, z = zoomRef.current, d = nodesRef.current.find(n => n.data.id === focus.id); if (!el || !z || !d) return;
    const t = zoomTransform(el), box = el.getBoundingClientRect();
    const sx = t.x + (d.y + W / 2) * t.k, sy = t.y + d.x * t.k;
    const tx = sx < box.width * 0.12 ? box.width * 0.25 : sx > box.width * 0.55 ? box.width * 0.35 : sx;
    const ty = sy < box.height * 0.14 || sy > box.height * 0.86 ? box.height / 2 : sy;
    if (Math.abs(tx - sx) < 1 && Math.abs(ty - sy) < 1) return;
    select(el).transition().duration(duration()).ease(easeCubicOut).call(z.transform, zoomIdentity.translate(t.x + tx - sx, t.y + ty - sy).scale(t.k));
  }, [focus, duration]);

  // The search card opens a finder beside it that lists everything in the branch, riskiest first.
  useEffect(() => {
    live.current.openFinder = id => {
      const d = nodesRef.current.find(n => n.data.id === id); if (!d?.data.stub) return;
      setFinder({ stub: d.data.stub, x: d.y, y: d.x, q: "" });
    };
  }, []);
  useEffect(() => {
    if (!finder) return;
    const away = (e: MouseEvent) => { const t = e.target as Element | null; if (!t?.closest("[data-finder]") && !t?.closest(`.${styles.map} .sfield`)) setFinder(null); };
    document.addEventListener("mousedown", away, true);
    return () => document.removeEventListener("mousedown", away, true);
  }, [finder]);
  const found = useMemo(() => {
    if (!finder) return [];
    const q = finder.q.trim().toLowerCase();
    return finder.stub.list.filter(child => !q || child.label.toLowerCase().includes(q));
  }, [finder]);
  useLayoutEffect(() => {
    const el = finderRef.current; if (!finder || !el) return;
    const GAP = 18, cardLeft = cam.x + finder.x * cam.k, cardRight = cam.x + (finder.x + W) * cam.k;
    // Beside the card with a clear gap: to its right, or to its left when the right side has no room.
    const left = cardRight + GAP + el.offsetWidth <= cam.w - 8 ? cardRight + GAP : Math.max(8, cardLeft - GAP - el.offsetWidth);
    el.style.left = `${left}px`;
    el.style.top = `${Math.max(8, Math.min(cam.y + finder.y * cam.k - 24, cam.h - el.offsetHeight - 8))}px`;
  }, [finder, cam, found.length]);
  const choose = (child: InventoryGraphNode) => { if (!finder) return; handlers.onPick(finder.stub.owner, child); setFinder(null); };

  const zoomBy = (factor: number) => { const el = svgRef.current, z = zoomRef.current; if (el && z) select(el).transition().duration(250).call(z.scaleBy, factor); };
  const centerSelected = () => { const d = nodesRef.current.find(n => n.data.id === selected) ?? nodesRef.current[0]; if (d) centerOn(d, 1); };
  const toggleFullscreen = () => { const el = stageRef.current; if (!el) return; if (document.fullscreenElement) void document.exitFullscreen(); else void el.requestFullscreen?.(); };
  const heads = useMemo(() => cols.map(c => {
    const kind = c.kinds.find(k => HEAD_LABEL[k]); if (!kind) return null;
    const x = cam.x + (c.y + W / 2) * cam.k;
    return x < -60 || x > cam.w + 60 ? null : { x, label: HEAD_LABEL[kind], color: HEAD_COLOR[kind] };
  }), [cols, cam]);

  return <section ref={stageRef} aria-label="AI estate map" aria-busy={busy} className={styles.stage} style={{ "--stage-h": `${cam.h}px` } as React.CSSProperties}>
    <svg ref={svgRef} role="group" aria-label="AI by surface and location" className={styles.map}/>
    {fullscreen ? <FullscreenMenu onLeave={() => { if (document.fullscreenElement) void document.exitFullscreen(); }}/> : null}
    <div className={styles.heads} aria-hidden="true">{heads.map((hd, i) => hd ? <span key={i} className={styles.head} style={{ left: hd.x, color: hd.color }}>{hd.label}</span> : null)}</div>
    <div className={styles.kdock} data-pinned={pinned ? "" : undefined}>
      <button type="button" className={styles.ktab} aria-label="Show map overview" aria-expanded={pinned} onClick={() => setPinned(value => !value)}><Icon d="M9 5l7 7-7 7" size={18} sw={2.6}/></button>
      <div className={styles.kpis} role="group" aria-label="Map overview">
        <div className={styles.kh}>
          <span>Map overview</span>
          <button type="button" className={styles.kpin} aria-pressed={pinned} aria-label={pinned ? "Unpin overview" : "Keep overview open"} title={pinned ? "Unpin" : "Keep open"} onClick={() => setPinned(value => !value)}>
            <Icon d={pinned ? "M18 6L6 18M6 6l12 12" : "M12 17v5M9 3h6l-1 6 3 3H7l3-3z"} size={14}/>
          </button>
        </div>
        <p className={styles.ksub}>{summary.total.toLocaleString("en-US")} AI items{summary.categories.length ? ` across ${summary.categories.length} surfaces` : ""}</p>
        {summary.categories.length ? <div role="group" aria-label="Surfaces" className={styles.ksurf}>
          <div className={styles.kcap}>Surfaces</div>
          <button type="button" className={styles.ksr} aria-pressed={!summary.activeCategories.length} onClick={() => summary.onCategories([])}>
            <span className={styles.kl}>All surfaces</span><b>{summary.total.toLocaleString("en-US")}</b><Icon d="M5 12l4 4 10-10" size={14} sw={2.4}/>
          </button>
          {summary.categories.map(surface => {
            const on = summary.activeCategories.includes(surface.value);
            return <button key={surface.value} type="button" className={styles.ksr} aria-pressed={on}
              onClick={() => summary.onCategories(on ? summary.activeCategories.filter(value => value !== surface.value) : [...summary.activeCategories, surface.value])}>
              <span className={styles.kl}>{surface.label}</span><b>{surface.count.toLocaleString("en-US")}</b><Icon d="M5 12l4 4 10-10" size={14} sw={2.4}/>
            </button>;
          })}
        </div> : null}
      </div>
    </div>
    <div className={styles.note} aria-hidden="true">
      <span>{summary.total} AI items · counts are exact; long branches link to the list</span>
      <span><i style={{ background: "#d93b4c" }}/>Unsanctioned</span><span><i style={{ background: "#c87513" }}/>Awaiting decision</span><span><i style={{ background: "#10b981" }}/>Sanctioned</span>
    </div>
    <div className={styles.zoom} role="group" aria-label="Map controls">
      <button type="button" aria-label="Zoom out" title="Zoom out (−)" onClick={() => zoomBy(0.8)}><Icon d="M5 12h14"/></button>
      <span className={styles.zval}>{Math.round(cam.k * 100)}%</span>
      <button type="button" aria-label="Zoom in" title="Zoom in (+)" onClick={() => zoomBy(1.25)}><Icon d="M12 5v14M5 12h14"/></button>
      <i/>
      <button type="button" aria-label="Fit estate to canvas" title="Fit to screen (0)" onClick={fit}><Icon d="M3 8V5a2 2 0 0 1 2-2h3M16 3h3a2 2 0 0 1 2 2v3M21 16v3a2 2 0 0 1-2 2h-3M8 21H5a2 2 0 0 1-2-2v-3"/></button>
      <button type="button" aria-label="Center on selection" title="Center on selection" onClick={centerSelected}><Icon d="M12 2v4M12 18v4M2 12h4M18 12h4M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z"/></button>
      <i/>
      <button type="button" aria-label="Expand all branches" title="Expand all branches" onClick={() => { live.current.handlers.onExpandAll(); window.setTimeout(fit, 120); }}><Icon d="M7 15l5 5 5-5M7 9l5-5 5 5"/></button>
      <button type="button" aria-label="Collapse to the top level" title="Collapse to top level" onClick={() => { live.current.handlers.onCollapseAll(); window.setTimeout(fit, 120); }}><Icon d="M7 20l5-5 5 5M7 4l5 5 5-5"/></button>
      <i/>
      <button type="button" aria-label={fullscreen ? "Exit full screen" : "Full screen"} title={fullscreen ? "Exit full screen" : "Full screen"} onClick={toggleFullscreen}><Icon d={fullscreen ? "M4 14h6v6M20 10h-6V4M14 10l7-7M3 21l7-7" : "M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"} size={18}/></button>
    </div>
    {finder ? <div ref={finderRef} data-finder className={styles.finder} role="dialog" aria-label={`Search ${finder.stub.noun}`}
>
      <input autoFocus value={finder.q} placeholder={`Search all ${finder.stub.list.length} ${finder.stub.noun}…`} aria-label={`Search ${finder.stub.noun}`}
        onChange={e => setFinder({ ...finder, q: e.target.value })}
        onKeyDown={e => { if (e.key === "Escape") setFinder(null); else if (e.key === "Enter" && found[0]) choose(found[0]); }}/>
      <div className={styles.fl}>
        {found.length ? found.map(child => <button key={child.id} type="button" onClick={() => choose(child)}>
          <i style={{ background: child.kind === "item" ? child.decision === "unsanctioned" ? DECISION.unsanctioned : child.decision === "authorization_queue" ? DECISION.authorization_queue : child.decision === "sanctioned" ? DECISION.sanctioned : nodeTint(child) : (child.review?.unsanctioned ?? 0) ? DECISION.unsanctioned : (child.review?.authorization_queue ?? 0) ? DECISION.authorization_queue : nodeTint(child) }}/>
          <span>{child.label}</span><em>{child.kind === "item" ? child.state?.label ?? "" : nodeHint(child)}</em>
        </button>) : <div className={styles.empty}>No match</div>}
      </div>
      {finder.stub.more ? <button type="button" className={styles.flist} onClick={() => { handlers.onShowAll(finder.stub.owner, undefined); setFinder(null); }}>+{finder.stub.more} more not loaded here. Show all in the list</button> : null}
    </div> : null}
    {children}
  </section>;
}
