"use client";
import { useEffect, useRef, useState } from "react";
import { tallyFetch } from "../../lib/tally";
import { inventoryQuery, type InventoryDetail, type InventoryFilters, type InventoryGraph, type InventoryPage } from "../../lib/ai-inventory";

const PAGE_SIZE = 50;

async function load<T>(path: string, signal: AbortSignal, what: string, valid: (value: T) => boolean): Promise<T> {
  const response = await tallyFetch(path, { cache: "no-store", signal });
  if (response.status === 404) throw new Error(`This ${what} is no longer in the inventory. It may have been removed by retention or source deletion.`);
  if (!response.ok) throw new Error(response.status === 403 ? `Your role cannot view this ${what}.` : `The ${what} could not load. A failed request is not an empty inventory; retry to check again.`);
  const value = await response.json() as T;
  // An older or embedding API without the inventory read model must not look like an empty estate.
  if (!value || !valid(value)) throw new Error(`The ${what} response was not recognized. This server may not support the AI inventory yet.`);
  return value;
}
const validPage = (page: InventoryPage) => Array.isArray(page.items) && Number.isFinite(page.total) && Boolean(page.scope) && Array.isArray(page.facets?.surface) && Array.isArray(page.facets?.evidence) && Array.isArray(page.limits);
const validDetail = (detail: InventoryDetail) => Boolean(detail.item?.key) && Array.isArray(detail.evidence) && Array.isArray(detail.records) && Boolean(detail.timeline) && Boolean(detail.scope);
const validGraph = (graph: InventoryGraph) => Array.isArray(graph.root?.children) && Number.isFinite(graph.total);

/**
 * One server page at a time. Previous pages are revisited by their cursors, never merged. A decision or
 * flag refetches in the background: the rows stay on screen and the page number stays, and `refreshing`
 * says an answer is on the way. Only a new filter or a full reload (`epoch`) starts again from page one.
 */
export function useInventoryPage(filters: InventoryFilters, refreshToken: number, fresh = false, epoch = 0) {
  const generation = JSON.stringify([filters, epoch]);
  const [cursors, setCursors] = useState<{ generation: string; stack: (string | undefined)[] }>({ generation, stack: [undefined] });
  const stack = cursors.generation === generation ? cursors.stack : [undefined];
  const cursor = stack[stack.length - 1];
  const scope = JSON.stringify([generation, cursor]);
  const key = JSON.stringify([scope, refreshToken]);
  const [result, setResult] = useState<{ key: string; scope: string; data?: InventoryPage; error?: string } | null>(null);
  const [retry, setRetry] = useState(0);
  // A refresh rebuilds once; later filter or page changes read the rebuilt snapshot.
  const freshFor = useRef<number | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    const rebuild = fresh && !cursor && freshFor.current !== refreshToken;
    if (rebuild) freshFor.current = refreshToken;
    const query = inventoryQuery(filters, { limit: String(PAGE_SIZE), cursor, fresh: rebuild ? "true" : undefined });
    load<InventoryPage>(`/ai-inventory?${query}`, controller.signal, "AI inventory", validPage)
      .then(data => { if (!controller.signal.aborted) setResult({ key, scope, data }); })
      .catch(cause => { if (!controller.signal.aborted) setResult({ key, scope, error: cause instanceof Error ? cause.message : "AI inventory unavailable." }); });
    return () => controller.abort();
    // `key` captures filters, refresh and cursor; `retry` re-requests the same page.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, retry]);
  const current = result?.key === key ? result : null;
  // The same page one refresh ago is still the right thing to show while the new answer loads.
  const shown = current ?? (result?.scope === scope && result.data ? result : null);
  return {
    data: shown?.data, error: current?.error, loading: !shown, refreshing: !current,
    page: stack.length, pageSize: PAGE_SIZE,
    next: shown?.data?.next_cursor ? () => setCursors({ generation, stack: [...stack, shown.data!.next_cursor!] }) : undefined,
    previous: stack.length > 1 ? () => setCursors({ generation, stack: stack.slice(0, -1) }) : undefined,
    retry: () => setRetry(value => value + 1),
  };
}

export function useInventoryItem(key: string | null, window: number, refreshToken: number) {
  const scope = JSON.stringify([key, window]);
  const id = JSON.stringify([scope, refreshToken]);
  const [result, setResult] = useState<{ id: string; scope: string; data?: InventoryDetail; error?: string } | null>(null);
  useEffect(() => {
    if (!key) return;
    const controller = new AbortController();
    load<InventoryDetail>(`/ai-inventory/${encodeURIComponent(key)}?window_days=${window}`, controller.signal, "AI item", validDetail)
      .then(data => { if (!controller.signal.aborted) setResult({ id, scope, data }); })
      .catch(cause => { if (!controller.signal.aborted) setResult({ id, scope, error: cause instanceof Error ? cause.message : "AI item unavailable." }); });
    return () => controller.abort();
  }, [id, key, window, scope]);
  const current = result?.id === id ? result : null;
  // The open item stays as it was while a decision or flag reloads it, so the panel does not blink to "Loading…".
  const shown = current ?? (result?.scope === scope && result.data ? result : null);
  return { data: shown?.data, error: current?.error, loading: Boolean(key) && !shown };
}

export function useInventoryGraph(filters: InventoryFilters, refreshToken: number, enabled: boolean, fresh = false) {
  const id = JSON.stringify([filters, refreshToken]);
  const [result, setResult] = useState<{ id: string; data?: InventoryGraph; error?: string } | null>(null);
  const freshFor = useRef<number | null>(null);
  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    const rebuild = fresh && freshFor.current !== refreshToken;
    if (rebuild) freshFor.current = refreshToken;
    load<InventoryGraph>(`/ai-inventory/graph?${inventoryQuery(filters, { fresh: rebuild ? "true" : undefined })}`, controller.signal, "AI map", validGraph)
      .then(data => { if (!controller.signal.aborted) setResult({ id, data }); })
      .catch(cause => { if (!controller.signal.aborted) setResult({ id, error: cause instanceof Error ? cause.message : "AI map unavailable." }); });
    return () => controller.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, enabled]);
  const current = result?.id === id ? result : null;
  // Keep drawing the previous map while a new one loads. Without this, flagging an item (which
  // reloads the graph) swapped the whole map for an empty placeholder until the answer came back.
  const shown = current ?? result;
  return { data: shown?.data, error: current?.error, loading: enabled && !current };
}
