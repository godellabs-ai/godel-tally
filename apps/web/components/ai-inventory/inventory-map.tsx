"use client";
import { useCallback, useMemo, useState } from "react";
import { Radar, SearchX } from "lucide-react";
import { EmptyState } from "@/components/ui/empty-state";
import type { InventoryFacet, InventoryGraph, InventoryGraphNode } from "../../lib/ai-inventory";
import styles from "../agent-map/estate-map.module.css";
import { EstateMapStage, type EstateMapHandlers } from "../agent-map/estate-map";
import { MapPanel } from "../agent-map/estate-map-panel";

const placeholder: InventoryGraphNode = { id: "estate", kind: "estate", label: "AI estate", children: [] };

function collect(node: InventoryGraphNode): string[] { return node.kind === "item" ? [] : [node.id, ...node.children.flatMap(collect)]; }
function index(node: InventoryGraphNode, parent: InventoryGraphNode | undefined, into: Map<string, { node: InventoryGraphNode; parent?: InventoryGraphNode }>) {
  into.set(node.id, { node, parent }); node.children.forEach(child => index(child, node, into)); return into;
}

/** The AI estate map: the Estate map canvas (camera, level of detail, summary drawer) fed by the backend graph. */
export function InventoryMap({ graph, facets, categoryFilter, onCategoryFilter, loading, error, filtered, onOpen, onShowAll, onRetry }: {
  graph?: InventoryGraph; facets?: { category: InventoryFacet[]; surface: InventoryFacet[]; evidence: InventoryFacet[] };
  categoryFilter: string[]; onCategoryFilter: (category: string[]) => void; loading: boolean; error?: string; filtered: boolean; onOpen: (key: string) => void;
  onShowAll: (node: InventoryGraphNode, parent?: InventoryGraphNode) => void; onRetry: () => void;
}) {
  const root = graph?.root;
  const [expanded, setExpanded] = useState<Set<string> | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [focus, setFocus] = useState<{ id: string; n: number } | null>(null);
  const [panel, setPanel] = useState<string | null>(null);
  const [picks, setPicks] = useState<Record<string, string>>({});
  const open = useMemo(() => expanded ?? new Set(["estate", ...(root?.children.length === 1 ? [root.children[0].id] : [])]), [expanded, root]);
  const nodes = useMemo(() => root ? index(root, undefined, new Map()) : new Map<string, { node: InventoryGraphNode; parent?: InventoryGraphNode }>(), [root]);

  const select = useCallback((id: string) => { setSelected(id); setFocus(old => ({ id, n: (old?.n ?? 0) + 1 })); }, []);
  // Only one branch is open at a time among siblings; opening a node closes the others beside it.
  const drop = (next: Set<string>, node: InventoryGraphNode) => { collect(node).forEach(id => next.delete(id)); };
  const openOnly = useCallback((node: InventoryGraphNode, parent?: InventoryGraphNode) => {
    const next = new Set(open);
    parent?.children.forEach(sibling => { if (sibling.id !== node.id) drop(next, sibling); });
    next.add(node.id); setExpanded(next);
  }, [open]);
  const handlers: EstateMapHandlers = {
    onGroup(node, parent, wasSelected) {
      if (node.children.length) {
        if (!open.has(node.id)) openOnly(node, parent);
        else if (wasSelected) { const next = new Set(open); drop(next, node); setExpanded(next); }
      }
      select(node.id);
    },
    onToggle(node, parent) {
      if (open.has(node.id)) { const next = new Set(open); drop(next, node); setExpanded(next); } else openOnly(node, parent);
    },
    onItem(node) { select(node.id); },
    onShowAll,
    onPick(owner, child) { setPicks(old => ({ ...old, [owner.id]: child.id })); if (!open.has(owner.id)) openOnly(owner, nodes.get(owner.id)?.parent); select(child.id); },
    onDetails(node) { if (node.kind === "item") { if (node.key) onOpen(node.key); } else setPanel(node.id); },
    onExpandAll() { if (root) setExpanded(new Set(collect(root))); },
    onCollapseAll() { setExpanded(new Set(["estate"])); setSelected(null); setPanel(null); },
  };
  const panelNode = panel ? nodes.get(panel) : undefined;
  const summary = { total: graph?.total ?? 0, categories: (facets?.category ?? []).filter(facet => facet.count > 0 || categoryFilter.includes(facet.value)), activeCategories: categoryFilter, onCategories: onCategoryFilter };
  const empty = Boolean(root && !root.children.length);

  return <>
    <EstateMapStage busy={loading} root={root ?? placeholder} open={open} picks={picks} selected={selected} focus={focus} summary={summary} handlers={handlers}>
      {error ? <div role="alert" className={`${styles.msg} bg-card`}>{error}<button className="underline" onClick={onRetry}>Retry</button></div> : null}
      {!error && !root ? <p role="status" className={`${styles.msg} bg-card`}>Loading the AI estate map…</p> : null}
      {!error && empty ? <div className={`${styles.msg} bg-card`}><EmptyState variant="inline" icon={filtered ? SearchX : Radar} title={filtered ? "No AI matches the current filters" : "No AI evidence from connected sources yet"} description={filtered ? "Try removing a filter or widening your search." : "Scan this computer above, or connect a source in Connectors, to start mapping your AI estate. This reflects what sources report, not proof that no AI is present."} /></div> : null}
    </EstateMapStage>
    {panelNode && root ? <MapPanel root={root} node={panelNode.node} facets={facets} onClose={() => setPanel(null)}
      onPick={child => { const next = new Set(open); next.add(panelNode.node.id); setExpanded(next); setPicks(old => ({ ...old, [panelNode.node.id]: child.id })); setPanel(null); select(child.id); }}
      onOpenItem={key => { setPanel(null); onOpen(key); }}
      onShowAll={panelNode.node.kind === "estate" ? undefined : () => { setPanel(null); onShowAll(panelNode.node, panelNode.parent); }}/> : null}
  </>;
}
