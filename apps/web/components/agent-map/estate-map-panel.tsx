"use client";
import { useEffect, useMemo, useRef, type ReactNode } from "react";
import type { InventoryFacet, InventoryGraphNode } from "../../lib/ai-inventory";
import { AiMark } from "../ai-inventory/inventory-list";
import { TocRail, useSectionSpy } from "../ui/toc-rail";
import { byRisk, nodeHint, nodeIcon, nodeTint } from "./estate-map";
import styles from "./estate-map.module.css";

const kindLabel = { estate: "AI estate", category: "Surface", location: "Device · tenant · workload", item: "AI" } as const;
const DECISION = { sanctioned: ["Sanctioned", "#10b981", "ok"], unsanctioned: ["Unsanctioned", "#d93b4c", "risk"], authorization_queue: ["Awaiting decision", "#c87513", "warn"] } as const;
const SHOWN = 12;

const leaves = (node: InventoryGraphNode): InventoryGraphNode[] => node.kind === "item" ? [node] : node.children.flatMap(leaves);
const pathTo = (root: InventoryGraphNode, id: string, trail: InventoryGraphNode[] = []): InventoryGraphNode[] | null => {
  const next = [...trail, root];
  if (root.id === id) return next;
  for (const child of root.children) { const found = pathTo(child, id, next); if (found) return found; }
  return null;
};

interface Section { id: string; title: string; body: ReactNode }

function Bars({ rows, total }: { rows: Array<{ key: string; label: string; count: number; color: string; onClick?: () => void }>; total: number }) {
  const max = Math.max(1, ...rows.map(row => row.count));
  return <div className={styles.bars}>
    {rows.map(row => {
      const inner = <>
        <span className={styles.bl}>{row.label}</span><span className={styles.num}>{row.count.toLocaleString("en-US")}{total ? ` · ${Math.round(row.count / total * 100)}%` : ""}</span>
        <span className={styles.track}><span className={styles.fill} style={{ width: `${Math.max(2, row.count / max * 100)}%`, background: row.color }}/></span>
      </>;
      return row.onClick ? <button key={row.key} type="button" className={`${styles.bar} ${styles.barbtn}`} onClick={row.onClick}>{inner}</button> : <div key={row.key} className={styles.bar}>{inner}</div>;
    })}
  </div>;
}

/** Details for a branch of the map: what is in it, where decisions are outstanding, and each AI item, with a contents rail. */
export function MapPanel({ root, node, facets, onClose, onPick, onOpenItem, onShowAll }: {
  root: InventoryGraphNode; node: InventoryGraphNode; facets?: { category?: InventoryFacet[]; surface: InventoryFacet[]; evidence: InventoryFacet[] };
  onClose: () => void; onPick: (child: InventoryGraphNode) => void; onOpenItem: (key: string) => void; onShowAll?: () => void;
}) {
  const close = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    close.current?.focus();
    const key = (event: KeyboardEvent) => { if (event.key === "Escape") onClose(); };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, [onClose]);

  const items = useMemo(() => leaves(node).sort(byRisk), [node]);
  const review = node.review ?? {};
  const total = node.count ?? items.length;
  const decided = (review.sanctioned ?? 0) + (review.unsanctioned ?? 0) + (review.authorization_queue ?? 0);
  const neutral = Math.max(0, total - decided);
  const attention = items.filter(item => item.decision === "unsanctioned" || item.decision === "authorization_queue");
  const crumbs = (pathTo(root, node.id) ?? []).slice(0, -1).map(step => step.label).join(" › ");
  const outside = (node.more ?? 0) + node.children.reduce((sum, child) => sum + (child.more ?? 0), 0);

  const sections: Section[] = [];
  sections.push({ id: "overview", title: "Overview", body: <div className={styles.stats}>
    <div className={styles.stat}><b>{total.toLocaleString("en-US")}</b><span>AI items</span></div>
    <div className={`${styles.stat} ${styles.ok}`}><b>{(review.sanctioned ?? 0).toLocaleString("en-US")}</b><span>Sanctioned</span></div>
    <div className={`${styles.stat} ${review.unsanctioned ? styles.risk : ""}`}><b>{(review.unsanctioned ?? 0).toLocaleString("en-US")}</b><span>Unsanctioned</span></div>
    <div className={`${styles.stat} ${review.authorization_queue ? styles.warn : ""}`}><b>{(review.authorization_queue ?? 0).toLocaleString("en-US")}</b><span>Awaiting decision</span></div>
  </div> });
  if (total > 0) {
    const parts = [...(["sanctioned", "unsanctioned", "authorization_queue"] as const).map(key => ({ key, label: DECISION[key][0], color: DECISION[key][1], n: review[key] ?? 0 })), { key: "none", label: "No decision needed", color: "#8b8fb3", n: neutral }].filter(part => part.n > 0);
    sections.push({ id: "decisions", title: "Decisions", body: <>
      <div className={styles.cbar} role="img" aria-label={parts.map(part => `${part.label} ${part.n}`).join(", ")}>{parts.map(part => <span key={part.key} style={{ flex: part.n, background: part.color }}/>)}</div>
      <ul className={styles.clist}>{parts.map(part => <li key={part.key}><i style={{ background: part.color }}/>{part.label}<em>{part.n.toLocaleString("en-US")} · {Math.round(part.n / total * 100)}%</em></li>)}</ul>
    </> });
  }
  const surfaceFacets = facets?.category?.filter(facet => facet.count > 0) ?? [], evidenceFacets = facets?.evidence.filter(facet => facet.count > 0) ?? [];
  const bySurface = node.kind === "estate" && surfaceFacets.length ? surfaceFacets : null;
  if (bySurface || node.children.length) {
    const rows = bySurface ? bySurface.map(facet => ({ key: facet.value, label: facet.label, count: facet.count, color: "#10b981" }))
      : [...node.children].sort(byRisk).slice(0, SHOWN).map(child => ({ key: child.id, label: child.label, count: child.count ?? 1, color: nodeTint(child), onClick: () => onPick(child) }));
    sections.push({ id: "breakdown", title: bySurface ? "By surface" : node.kind === "category" ? "By location" : "Breakdown", body: <Bars rows={rows} total={bySurface ? bySurface.reduce((sum, facet) => sum + facet.count, 0) : total}/> });
  }
  if (node.kind === "estate" && evidenceFacets.length) {
    sections.push({ id: "evidence", title: "Evidence", body: <Bars rows={evidenceFacets.map(facet => ({ key: facet.value, label: facet.label, count: facet.count, color: "#6366f1" }))} total={0}/> });
  }
  const itemRow = (item: InventoryGraphNode) => {
    const d = item.decision && item.decision !== "not_applicable" ? DECISION[item.decision] : null;
    return <button key={item.id} type="button" className={styles.row} onClick={() => item.key && onOpenItem(item.key)}>
      <AiMark name={item.label} surface={item.surface ?? ""} className="size-8"/>
      <span className={styles.rtext}><span className={styles.rn}>{item.label}</span><span className={styles.rsub}>{item.state?.label ?? ""}</span></span>
      {d ? <span className={`${styles.pill} ${styles[d[2]]}`}>{d[0]}</span> : null}
    </button>;
  };
  if (attention.length) sections.push({ id: "attention", title: "Needs attention", body: <div className={styles.rows}>{attention.slice(0, SHOWN).map(itemRow)}</div> });
  if (items.length) sections.push({ id: "items", title: `AI in this branch`, body: <>
    <div className={styles.rows}>{items.slice(0, SHOWN).map(itemRow)}</div>
    {items.length > SHOWN || outside ? <p className={styles.psub} style={{ marginTop: 8 }}>+{Math.max(0, items.length - SHOWN) + outside} more. Open the list to see all of them.</p> : null}
  </> });
  if (onShowAll) sections.push({ id: "actions", title: "Next steps", body: <div className={styles.actions}><button type="button" className={`${styles.pbtn} ${styles.primary}`} onClick={onShowAll}>Show in list</button></div> });

  const { scroller, active: activeSection, pad, go, scrollProps } = useSectionSpy(sections.map(section => section.id));

  return <>
    <div className={styles.scrim} onClick={onClose} aria-hidden="true"/>
    <aside role="dialog" aria-modal="true" aria-label={`${node.label} details`} className={styles.panel}>
      <div className={styles.pmain}>
        <div className={styles.phead}>
          <span className={styles.pico}><svg viewBox="0 0 24 24" aria-hidden="true"><path d={nodeIcon(node)}/></svg></span>
          <div className="min-w-0">
            <div className={styles.eyebrow}>{kindLabel[node.kind]}</div>
            <h2 className={styles.ptitle}>{node.label}</h2>
            <div className={styles.psub}>{crumbs ? `${crumbs} · ` : ""}{nodeHint(node)}</div>
          </div>
          <button ref={close} type="button" className={styles.pclose} aria-label="Close panel" onClick={onClose}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><path d="M18 6L6 18M6 6l12 12"/></svg>
          </button>
        </div>
        <div ref={scroller} {...scrollProps} className={styles.pbody}>
          {sections.map(section => <section key={section.id} data-sec={section.id} className={styles.psec}><h3>{section.title}</h3>{section.body}</section>)}
          <div aria-hidden="true" style={{ height: pad, flex: "none" }}/>
        </div>
      </div>
      <TocRail sections={sections} active={activeSection} onGo={go}/>
    </aside>
  </>;
}
