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

/** One server page at a time. Previous pages are revisited by their cursors, never merged. */
export function useInventoryPage(filters: InventoryFilters, refreshToken: number, fresh = false) {
  const generation = JSON.stringify([filters, refreshToken]);
  const [cursors, setCursors] = useState<{ generation: string; stack: (string | undefined)[] }>({ generation, stack: [undefined] });
  const stack = cursors.generation === generation ? cursors.stack : [undefined];
  const cursor = stack[stack.length - 1];
  const key = JSON.stringify([generation, cursor]);
  const [result, setResult] = useState<{ key: string; data?: InventoryPage; error?: string } | null>(null);
  const [retry, setRetry] = useState(0);
  // A refresh rebuilds once; later filter or page changes read the rebuilt snapshot.
  const freshFor = useRef<number | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    const rebuild = fresh && !cursor && freshFor.current !== refreshToken;
    if (rebuild) freshFor.current = refreshToken;
    const query = inventoryQuery(filters, { limit: String(PAGE_SIZE), cursor, fresh: rebuild ? "true" : undefined });
    load<InventoryPage>(`/ai-inventory?${query}`, controller.signal, "AI inventory", validPage)
      .then(data => { if (!controller.signal.aborted) setResult({ key, data }); })
      .catch(cause => { if (!controller.signal.aborted) setResult({ key, error: cause instanceof Error ? cause.message : "AI inventory unavailable." }); });
    return () => controller.abort();
    // `key` captures filters, refresh and cursor; `retry` re-requests the same page.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, retry]);
  const current = result?.key === key ? result : null;
  return {
    data: current?.data, error: current?.error, loading: !current,
    page: stack.length, pageSize: PAGE_SIZE,
    next: current?.data?.next_cursor ? () => setCursors({ generation, stack: [...stack, current.data!.next_cursor!] }) : undefined,
    previous: stack.length > 1 ? () => setCursors({ generation, stack: stack.slice(0, -1) }) : undefined,
    retry: () => setRetry(value => value + 1),
  };
}

export function useInventoryItem(key: string | null, window: number, refreshToken: number) {
  const id = JSON.stringify([key, window, refreshToken]);
  const [result, setResult] = useState<{ id: string; data?: InventoryDetail; error?: string } | null>(null);
  useEffect(() => {
    if (!key) return;
    const controller = new AbortController();
    load<InventoryDetail>(`/ai-inventory/${encodeURIComponent(key)}?window_days=${window}`, controller.signal, "AI item", validDetail)
      .then(data => { if (!controller.signal.aborted) setResult({ id, data }); })
      .catch(cause => { if (!controller.signal.aborted) setResult({ id, error: cause instanceof Error ? cause.message : "AI item unavailable." }); });
    return () => controller.abort();
  }, [id, key, window]);
  const current = result?.id === id ? result : null;
  return { data: current?.data, error: current?.error, loading: Boolean(key) && !current };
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
  return { data: current?.data, error: current?.error, loading: enabled && !current };
}
