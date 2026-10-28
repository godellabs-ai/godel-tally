"use client";
import { useEffect, useRef, useState } from "react";
import { tallyFetch } from "../../lib/tally";
import type { EventAuthorizationStatus, EventStreamResponse } from "../../lib/event-stream";

export function useAgentEstate(status: EventAuthorizationStatus, refreshToken: number) {
  const [request, setRequest] = useState({ status, pages: 1, revision: 0 });
  if (request.status !== status) setRequest({ status, pages: 1, revision: request.revision + 1 });
  const generation = JSON.stringify([request.status, request.revision, refreshToken]);
  const key = JSON.stringify([generation, request.pages]);
  const cache = useRef<{ generation: string; pages: number; data: EventStreamResponse } | null>(null);
  const [result, setResult] = useState<{ key: string; generation: string; data: EventStreamResponse } | null>(null);
  const [failure, setFailure] = useState<{ key: string; message: string } | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const previous = cache.current?.generation === generation ? cache.current : null;
        let combined = previous?.data;
        let pages = previous?.pages ?? 0;
        while (pages < request.pages) {
          const params = new URLSearchParams({ include_identity: "true", page_size: "200", page: String(pages + 1), status: request.status });
          if (combined) params.set("snapshot", String(combined.snapshot));
          const response = await tallyFetch(`/event-stream?${params}`, { cache: "no-store", signal: controller.signal });
          if (!response.ok) throw new Error("The agent map could not load. Retry to fetch event and identity evidence.");
          const page: EventStreamResponse = await response.json();
          if (!Array.isArray(page.items) || !Array.isArray(page.findings) || !Array.isArray(page.sources) || !Number.isFinite(page.total) || !Number.isFinite(page.snapshot)) throw new Error("The agent map received an invalid response.");
          combined = combined ? { ...page, items: [...new Map([...combined.items, ...page.items].map(event => [event.observation_id, event])).values()],
            findings: [...new Map([...combined.findings, ...page.findings].map(finding => [`${finding.observation_id}:${finding.finding_id}`, finding])).values()],
            saas_inventory_states: {...combined.saas_inventory_states, ...page.saas_inventory_states}, oauth_states: {...combined.oauth_states, ...page.oauth_states}, sources: [...new Map([...combined.sources, ...page.sources].map(source => [source.connector_id, source])).values()], mcp_decisions: { ...combined.mcp_decisions, ...page.mcp_decisions }, software_states: { ...combined.software_states, ...page.software_states }, identities: { ...combined.identities, ...page.identities } } : page;
          pages = page.page;
          if (pages >= page.total_pages) break;
        }
        if (!controller.signal.aborted && combined) { cache.current = { generation, pages, data: combined }; setResult({ key, generation, data: combined }); setFailure(null); }
      } catch (cause) { if (!controller.signal.aborted) setFailure({ key, message: cause instanceof Error ? cause.message : "Agent map unavailable." }); }
    }
    void load(); return () => controller.abort();
  }, [generation, key, request]);
  const data = result?.generation === generation ? result.data : undefined;
  const error = failure?.key === key ? failure.message : undefined;
  return { data, error, loading: result?.key !== key && !error,
    retry: () => setRequest(old => ({ ...old, revision: old.revision + 1 })),
    loadMore: data && data.page < data.total_pages ? () => setRequest(old => ({ ...old, pages: old.pages + 1 })) : undefined };
}
