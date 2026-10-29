"use client";
import { CheckCircle2, CircleSlash, Hourglass, Layers } from "lucide-react";
import type { InventoryFacet, InventoryReview } from "../../lib/ai-inventory";

const cards: Array<{ value: InventoryReview; label: string; detail: string; icon: typeof Layers; tone: string }> = [
  { value: "", label: "All AI", detail: "Everything sources report", icon: Layers, tone: "text-primary" },
  { value: "sanctioned", label: "Sanctioned", detail: "Approved for use", icon: CheckCircle2, tone: "text-pass" },
  { value: "unsanctioned", label: "Unsanctioned", detail: "Decided against", icon: CircleSlash, tone: "text-destructive" },
  { value: "authorization_queue", label: "Authorization queue", detail: "Needs a decision", icon: Hourglass, tone: "text-warning" },
];

/** Decision counts for the current filters; selecting one filters the map and list. */
export function ReviewStrip({ facets, review, onChange }: { facets?: InventoryFacet[]; review: InventoryReview; onChange: (review: InventoryReview) => void }) {
  const count = (value: InventoryReview) => facets?.find(facet => facet.value === value)?.count;
  return <div role="group" aria-label="Authorization status" className="grid grid-cols-2 gap-2 lg:grid-cols-4">
    {cards.map(card => {
      const active = review === card.value;
      const value = count(card.value);
      return <button key={card.label} type="button" aria-pressed={active} onClick={() => onChange(active && card.value ? "" : card.value)}
        className={`flex min-w-0 items-center gap-3 rounded-xl border bg-card px-3 py-2.5 text-left transition-colors ${active ? "border-primary ring-1 ring-primary" : "border-border hover:border-primary/50"}`}>
        <card.icon aria-hidden="true" className={`size-5 shrink-0 ${card.tone}`}/>
        <span className="min-w-0">
          <span className="block truncate text-xs font-semibold text-muted-foreground">{card.label}</span>
          <span className="block text-lg font-semibold leading-tight tabular-nums">{value ?? "—"}</span>
          <span className="block truncate text-[11px] text-muted-foreground">{card.detail}</span>
        </span>
      </button>;
    })}
  </div>;
}
