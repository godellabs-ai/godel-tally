"use client";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Search, X } from "lucide-react";
import { inventoryOnlyCount, reviewLabels, windowOptions, type InventoryFacet, type InventoryFilters, type InventoryReview } from "../../lib/ai-inventory";
import { Select } from "../ui/select";
import { FilterPopover } from "../ui/filter-popover";
import { StatusChips, decisionDot, type StatusChip } from "../ui/status-chips";

const SHOW: Array<Omit<StatusChip, "count">> = [
  { value: "", label: "All", solid: true },
  { value: "sanctioned", label: "Sanctioned", dot: decisionDot.sanctioned },
  { value: "unsanctioned", label: "Unsanctioned", dot: decisionDot.unsanctioned },
  { value: "authorization_queue", label: "Awaiting decision", dot: decisionDot.authorization_queue },
];
const reviewOptions = [{ value: "", label: "Any status" }, ...Object.entries(reviewLabels).map(([value, label]) => ({ value, label }))];

/** One compact row: leading controls (the view tabs), search, and a Filters popover of dropdowns. */
export function InventoryToolbar({ filters, query, onQuery, onChange, categories = [], surfaces, evidence, reviewCounts, leading, trailing }: {
  filters: InventoryFilters; query: string; onQuery: (value: string) => void; onChange: (next: InventoryFilters) => void;
  categories?: InventoryFacet[]; surfaces: InventoryFacet[]; evidence: InventoryFacet[]; reviewCounts?: InventoryFacet[]; leading?: ReactNode; trailing?: ReactNode;
}) {
  const count = filters.category.length + filters.surface.length + filters.evidence.length + (filters.review ? 1 : 0) + (filters.window !== 30 ? 1 : 0);
  const categoryOptions = categories.filter(facet => facet.count > 0 || filters.category.includes(facet.value)).map(facet => ({ value: facet.value, label: facet.label, count: facet.count }));
  const surfaceOptions = surfaces.filter(facet => facet.count > 0 || filters.surface.includes(facet.value)).map(facet => ({ value: facet.value, label: facet.label, count: facet.count }));
  const label = (facets: InventoryFacet[], value: string) => facets.find(facet => facet.value === value)?.label ?? value.replaceAll("_", " ");
  const active: Array<{ key: string; text: string; clear: () => void }> = [
    ...(filters.q ? [{ key: "q", text: `Search: ${filters.q}`, clear: () => { onQuery(""); onChange({ ...filters, q: "" }); } }] : []),
    ...filters.category.map(value => ({ key: `c:${value}`, text: label(categories, value), clear: () => onChange({ ...filters, category: filters.category.filter(item => item !== value) }) })),
    ...filters.surface.map(value => ({ key: `s:${value}`, text: label(surfaces, value), clear: () => onChange({ ...filters, surface: filters.surface.filter(item => item !== value) }) })),
    ...filters.evidence.map(value => ({ key: `e:${value}`, text: label(evidence, value), clear: () => onChange({ ...filters, evidence: filters.evidence.filter(item => item !== value) }) })),
    ...(filters.review ? [{ key: "r", text: reviewLabels[filters.review], clear: () => onChange({ ...filters, review: "" as InventoryReview }) }] : []),
    ...(filters.window !== 30 ? [{ key: "w", text: `Activity: last ${filters.window} days`, clear: () => onChange({ ...filters, window: 30 }) }] : []),
  ];
  const searchBox = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const slash = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey || /INPUT|SELECT|TEXTAREA/.test(target?.tagName ?? "") || target?.isContentEditable || document.querySelector('[role="dialog"]')) return;
      event.preventDefault(); searchBox.current?.focus();
    };
    document.addEventListener("keydown", slash);
    return () => document.removeEventListener("keydown", slash);
  }, []);
  const total = (value: string) => reviewCounts?.find(facet => facet.value === value)?.count;
  return <div className="min-w-0 space-y-2">
    <div className="flex flex-wrap items-center gap-x-2 gap-y-2">
      {leading}
      <span aria-hidden="true" className="mx-1 hidden h-5 w-px bg-border sm:block"/>
      <StatusChips label="Authorization status" value={filters.review} onChange={value => onChange({ ...filters, review: filters.review === value ? "" : value as InventoryReview })}
        options={SHOW.map(option => ({ ...option, count: total(option.value) ?? null }))}/>
      {/* Always takes its width, so the filters beside it do not move when the counts arrive. */}
      <span className="hidden min-w-[6.5rem] whitespace-nowrap text-xs text-muted-foreground 2xl:inline-block" title="Inventory items no authorization decision applies to; they are part of All.">{inventoryOnlyCount(reviewCounts) > 0 ? `+ ${inventoryOnlyCount(reviewCounts)} inventory only` : "\u00a0"}</span>
      <FilterPopover count={count} panelId="inventory-filters">{close => <>
        <Select multiple label="Surface" placeholder="All surfaces" options={categoryOptions} value={filters.category} onChange={category => onChange({ ...filters, category })}/>
        <Select multiple label="Evidence" placeholder="Any evidence" options={evidence.map(facet => ({ value: facet.value, label: facet.label, count: facet.count }))} value={filters.evidence} onChange={next => onChange({ ...filters, evidence: next })}/>
        <Select label="Review status" options={reviewOptions} value={filters.review} onChange={review => onChange({ ...filters, review: review as InventoryReview })}/>
        <div className="grid gap-1.5">
          <Select label="Activity window" neutral="30" options={windowOptions.map(days => ({ value: String(days), label: `Last ${days} days` }))} value={String(filters.window)} onChange={days => onChange({ ...filters, window: Number(days) })}/>
          <span className="text-xs text-muted-foreground">Installed, configured, seat and access evidence is not limited by this window.</span>
        </div>
        <div className="flex items-center justify-between border-t border-border pt-3">
          <button type="button" disabled={!count} onClick={() => onChange({ ...filters, category: [], surface: [], evidence: [], review: "", window: 30 })} className="text-xs font-semibold text-primary hover:underline disabled:text-muted-foreground disabled:no-underline">Clear filters</button>
          <button type="button" onClick={close} className="h-7 rounded-md bg-primary px-3 text-xs font-semibold text-primary-foreground hover:brightness-110">Done</button>
        </div>
      </>}</FilterPopover>
      <label className="relative ml-auto min-w-[160px] flex-1 basis-40 sm:max-w-[260px]">
        <Search aria-hidden="true" className="absolute left-2.5 top-2 size-4 text-muted-foreground"/>
        <input ref={searchBox} aria-label="Search AI inventory" maxLength={256} value={query} onChange={event => onQuery(event.target.value)} placeholder="Find AI, device, user…" className="h-8 w-full rounded-full border border-border bg-card pl-8 pr-9 text-[13px] outline-none placeholder:text-muted-foreground focus-visible:border-primary"/>
        <kbd aria-hidden="true" className="absolute right-2 top-1.5 grid h-5 min-w-5 place-items-center rounded border border-border px-1 font-mono text-[11px] text-muted-foreground">/</kbd>
      </label>
      {trailing}
    </div>
    {active.length ? <div aria-label="Active filters" className="flex flex-wrap items-center gap-1.5 text-xs">
      {active.map(item => <button key={item.key} type="button" onClick={item.clear} aria-label={`Remove filter ${item.text}`} className="inline-flex max-w-full items-center gap-1 rounded-md border border-border bg-muted/50 px-2 py-0.5 hover:bg-muted"><span className="truncate">{item.text}</span><X aria-hidden="true" className="size-3 shrink-0"/></button>)}
    </div> : null}
  </div>;
}
