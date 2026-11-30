"use client";
import { useEffect, useState } from "react";
import { Search } from "lucide-react";
import { tallyFetch } from "../../lib/tally";
import type { InventoryIdentityPage } from "../../lib/ai-inventory";
import { Button } from "../ui/button";

const PAGE = 50;

/** Every identity a source reported for one row, paged and searched on the server. */
export function IdentityList({ itemKey, total }: { itemKey: string; total: number }) {
  const [query, setQuery] = useState("");
  const [term, setTerm] = useState("");
  const [state, setState] = useState<{ term: string; pages: InventoryIdentityPage[]; error?: string } | null>(null);
  const [more, setMore] = useState(0);
  useEffect(() => {
    const timer = window.setTimeout(() => setTerm(query.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [query]);
  const current = state?.term === term ? state : null;
  const offset = current?.pages.at(-1)?.next_offset ?? 0;
  useEffect(() => {
    const controller = new AbortController();
    const params = new URLSearchParams({ limit: String(PAGE), offset: String(more && current ? offset : 0) });
    if (term) params.set("q", term);
    tallyFetch(`/ai-inventory/${encodeURIComponent(itemKey)}/identities?${params}`, { cache: "no-store", signal: controller.signal })
      .then(async response => {
        if (!response.ok) throw new Error("Identities could not load. Retry to check again.");
        const page = await response.json() as InventoryIdentityPage;
        if (!Array.isArray(page.items)) throw new Error("The identity response was not recognized.");
        setState(old => ({ term, pages: more && old?.term === term ? [...old.pages, page] : [page] }));
      })
      .catch(cause => { if (!controller.signal.aborted) setState({ term, pages: [], error: cause instanceof Error ? cause.message : "Identities unavailable." }); });
    return () => controller.abort();
    // `more` requests the next page of the same search; a new search starts over.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [itemKey, term, more]);
  const items = current?.pages.flatMap(page => page.items) ?? [];
  const found = current?.pages[0]?.total;
  return <div className="space-y-2">
    <label className="relative block">
      <Search aria-hidden="true" className="absolute left-2.5 top-2 size-4 text-muted-foreground"/>
      <input aria-label="Search associated identities" value={query} onChange={event => setQuery(event.target.value)} placeholder={`Search ${total} identities…`} className="h-8 w-full rounded-lg border border-border bg-card pl-8 pr-2 text-sm outline-none focus-visible:border-primary"/>
    </label>
    {current?.error ? <p role="alert" className="text-xs text-destructive">{current.error}</p> : null}
    {!current ? <p role="status" className="text-xs text-muted-foreground">Loading identities…</p> : <>
      <p role="status" className="text-xs text-muted-foreground">{found === undefined ? null : term ? `${found} matching “${term}”` : `${found} identities`}{items.length < (found ?? 0) ? ` · showing ${items.length}` : ""}</p>
      <ul aria-label="Associated identities" className="max-h-80 divide-y divide-border overflow-y-auto rounded-lg border border-border">
        {items.map((identity, index) => <li key={`${identity.label}:${identity.role}:${index}`} className="flex min-w-0 items-center justify-between gap-3 px-3 py-1.5 text-sm">
          <span className="truncate font-medium" title={identity.label}>{identity.label}</span>
          <span className="shrink-0 text-xs text-muted-foreground">{identity.role_label}</span>
        </li>)}
      </ul>
      {current.pages.at(-1)?.next_offset != null ? <Button size="xs" variant="outline" onClick={() => setMore(value => value + 1)}>Show {Math.min(PAGE, (found ?? 0) - items.length)} more</Button> : null}
    </>}
  </div>;
}
