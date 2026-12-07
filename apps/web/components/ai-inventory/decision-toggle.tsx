"use client";
import { Loader2 } from "lucide-react";
import type { EstateReviewAction } from "../../lib/estate";

export type DecisionValue = "undecided" | "sanctioned" | "unsanctioned";
export const decisionOf = (sanctioned: boolean | null | undefined): DecisionValue => sanctioned === true ? "sanctioned" : sanctioned === false ? "unsanctioned" : "undecided";

export const decisionSegments: Array<{ value: DecisionValue; action: EstateReviewAction; label: string; dot: string; active: string }> = [
  { value: "undecided", action: "clear_sanction", label: "Undecided", dot: "bg-muted-foreground", active: "border-border bg-card text-foreground shadow-xs" },
  { value: "sanctioned", action: "sanction", label: "Sanctioned", dot: "bg-pass", active: "border-pass/40 bg-pass/10 text-pass shadow-xs" },
  { value: "unsanctioned", action: "unsanction", label: "Unsanctioned", dot: "bg-destructive", active: "border-destructive/40 bg-destructive/10 text-destructive shadow-xs" },
];

/** The side panel's three-way selector: Undecided, Sanctioned, Unsanctioned. The one in effect is filled. */
export function DecisionToggle({ current, saving, canClear = true, onSelect, name }: {
  current: DecisionValue; saving: EstateReviewAction | null;
  /** False when the AI registry holds the decision: it can be flipped but not returned to undecided. */
  canClear?: boolean; onSelect: (action: EstateReviewAction) => void; name?: string;
}) {
  return <div role="group" aria-label={name ? `Decision for ${name}` : "Approval status"} className="grid grid-cols-3 gap-1 rounded-[10px] border border-border bg-muted/60 p-1">
    {decisionSegments.map(segment => {
      const on = segment.value === current;
      const locked = segment.value === "undecided" && !canClear && !on;
      return <button key={segment.value} type="button" aria-pressed={on} disabled={saving !== null || on || locked}
        title={locked ? "This decision is held by the AI registry; choose Sanctioned or Unsanctioned." : undefined}
        onClick={event => { event.stopPropagation(); onSelect(segment.action); }}
        className={`inline-flex items-center justify-center gap-1.5 rounded-[7px] border px-1 py-2.5 text-[13px] font-medium transition-all duration-150 focus-visible:outline-2 focus-visible:outline-primary disabled:cursor-default ${on ? segment.active : "border-transparent text-muted-foreground hover:bg-muted disabled:opacity-40 disabled:hover:bg-transparent"}`}>
        {saving === segment.action ? <Loader2 aria-hidden="true" className="size-3 animate-spin"/> : <span aria-hidden="true" className={`size-[7px] rounded-full ${on || segment.value !== "undecided" ? segment.dot : "bg-muted-foreground/60"}`}/>}{segment.label}
      </button>;
    })}
  </div>;
}
