"use client";
import { useEffect, useRef, useState } from "react";
import { Search, SlidersHorizontal, X } from "lucide-react";
import { reviewLabels, windowOptions, type InventoryFacet, type InventoryFilters, type InventoryReview } from "../../lib/ai-inventory";

const chip = (active: boolean) => `inline-flex shrink-0 items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-semibold transition-colors ${active ? "border-primary bg-primary text-primary-foreground" : "border-border bg-card text-muted-foreground hover:text-foreground"}`;
const toggle = (values: string[], value: string) => values.includes(value) ? values.filter(item => item !== value) : [...values, value];

/** Search and the surface filter stay visible; evidence, review and window sit in one compact control. */
export function InventoryToolbar({ filters, query, onQuery, onChange, surfaces, evidence }: {
  filters: InventoryFilters; query: string; onQuery: (value: string) => void; onChange: (next: InventoryFilters) => void;
  surfaces: InventoryFacet[]; evidence: InventoryFacet[];
}) {
  const [open, setOpen] = useState(false);
  const panel = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (event: MouseEvent) => { if (!panel.current?.contains(event.target as Node) && !trigger.current?.contains(event.target as Node)) setOpen(false); };
    const escape = (event: KeyboardEvent) => { if (event.key === "Escape") { setOpen(false); trigger.current?.focus(); } };
    document.addEventListener("mousedown", close); document.addEventListener("keydown", escape);
    return () => { document.removeEventListener("mousedown", close); document.removeEventListener("keydown", escape); };
  }, [open]);
  const secondary = filters.evidence.length + (filters.review ? 1 : 0) + (filters.window !== 30 ? 1 : 0);
  const visibleSurfaces = surfaces.filter(facet => facet.count > 0 || filters.surface.includes(facet.value));
  const label = (facets: InventoryFacet[], value: string) => facets.find(facet => facet.value === value)?.label ?? value.replaceAll("_", " ");
  const active: Array<{ key: string; text: string; clear: () => void }> = [
    ...(filters.q ? [{ key: "q", text: `Search: ${filters.q}`, clear: () => { onQuery(""); onChange({ ...filters, q: "" }); } }] : []),
    ...filters.surface.map(value => ({ key: `s:${value}`, text: label(surfaces, value), clear: () => onChange({ ...filters, surface: filters.surface.filter(item => item !== value) }) })),
    ...filters.evidence.map(value => ({ key: `e:${value}`, text: label(evidence, value), clear: () => onChange({ ...filters, evidence: filters.evidence.filter(item => item !== value) }) })),
    ...(filters.review ? [{ key: "r", text: reviewLabels[filters.review], clear: () => onChange({ ...filters, review: "" as InventoryReview }) }] : []),
    ...(filters.window !== 30 ? [{ key: "w", text: `Activity: last ${filters.window} days`, clear: () => onChange({ ...filters, window: 30 }) }] : []),
  ];
  return <div className="min-w-0 space-y-2">
    <div className="flex flex-wrap items-center gap-2">
      <label className="relative min-w-0 flex-1 basis-64">
        <Search aria-hidden="true" className="absolute left-3 top-2.5 size-4 text-muted-foreground"/>
        <input aria-label="Search AI inventory" maxLength={256} value={query} onChange={event => onQuery(event.target.value)} placeholder="Search AI, device, tenant, provider or reported user…" className="h-9 w-full rounded-lg border border-border bg-card pl-9 pr-3 text-sm outline-none focus-visible:border-primary"/>
      </label>
      <div className="relative">
        <button ref={trigger} type="button" aria-expanded={open} aria-controls="inventory-filters" onClick={() => setOpen(value => !value)} className={chip(secondary > 0)}><SlidersHorizontal aria-hidden="true" className="size-3.5"/>Filters{secondary ? ` · ${secondary}` : ""}</button>
        {open ? <div ref={panel} id="inventory-filters" role="group" aria-label="More filters" className="absolute right-0 z-30 mt-2 w-[min(20rem,calc(100vw-2rem))] space-y-4 rounded-xl border border-border bg-card p-4 text-sm shadow-lg">
          <fieldset><legend className="mb-2 text-xs font-semibold text-muted-foreground">Evidence</legend>
            <div className="grid gap-1.5">{evidence.map(facet => <label key={facet.value} className="flex items-center justify-between gap-3"><span className="flex items-center gap-2"><input type="checkbox" checked={filters.evidence.includes(facet.value)} onChange={() => onChange({ ...filters, evidence: toggle(filters.evidence, facet.value) })}/>{facet.label}</span><span className="tabular-nums text-xs text-muted-foreground">{facet.count}</span></label>)}</div>
          </fieldset>
          <label className="grid gap-1.5"><span className="text-xs font-semibold text-muted-foreground">Review status</span>
            <select value={filters.review} onChange={event => onChange({ ...filters, review: event.target.value as InventoryReview })} className="h-9 rounded-lg border border-border bg-card px-2"><option value="">Any status</option>{Object.entries(reviewLabels).map(([value, text]) => <option key={value} value={value}>{text}</option>)}</select>
          </label>
          <label className="grid gap-1.5"><span className="text-xs font-semibold text-muted-foreground">Activity window</span>
            <select value={filters.window} onChange={event => onChange({ ...filters, window: Number(event.target.value) })} className="h-9 rounded-lg border border-border bg-card px-2">{windowOptions.map(days => <option key={days} value={days}>Last {days} days</option>)}</select>
            <span className="text-xs text-muted-foreground">Installed, configured, seat and access evidence is not limited by this window.</span>
          </label>
        </div> : null}
      </div>
    </div>
    <div role="group" aria-label="Surface" className="flex min-w-0 gap-2 overflow-x-auto pb-1">
      <button type="button" aria-pressed={!filters.surface.length} onClick={() => onChange({ ...filters, surface: [] })} className={chip(!filters.surface.length)}>All surfaces</button>
      {visibleSurfaces.map(facet => <button key={facet.value} type="button" aria-pressed={filters.surface.includes(facet.value)} onClick={() => onChange({ ...filters, surface: toggle(filters.surface, facet.value) })} className={chip(filters.surface.includes(facet.value))}>{facet.label}<span className="tabular-nums opacity-80">{facet.count}</span></button>)}
    </div>
    {active.length ? <div aria-label="Active filters" className="flex flex-wrap items-center gap-1.5 text-xs">
      {active.map(item => <button key={item.key} type="button" onClick={item.clear} aria-label={`Remove filter ${item.text}`} className="inline-flex max-w-full items-center gap-1 rounded-md border border-border bg-muted/50 px-2 py-1 hover:bg-muted"><span className="truncate">{item.text}</span><X aria-hidden="true" className="size-3 shrink-0"/></button>)}
    </div> : null}
  </div>;
}
