"use client";

import { cn } from "@/lib/utils";

/** Shared look of a toolbar pill: the status chips, the Filters button and the like. */
export const pillClass = "inline-flex h-8 shrink-0 items-center gap-1.5 rounded-full border px-3 text-[12.5px] font-medium whitespace-nowrap transition-colors focus-visible:outline-2 focus-visible:outline-primary";
export const chipClass = (active: boolean) => cn(pillClass, active ? "border-primary bg-primary/10 text-primary" : "border-border bg-card text-foreground hover:border-primary/60");

/** Dot colours for authorization decisions, the same wherever a decision is shown as a chip. */
export const decisionDot = { sanctioned: "#10b981", unsanctioned: "#d93b4c", authorization_queue: "#c87513" } as const;

export interface StatusChip {
  value: string;
  label: string;
  /** A colour dot before the label. */
  dot?: string;
  /** A number after the label; `null` shows a dash while it is unknown. */
  count?: number | null;
  /** Fills the chip when chosen, for the "everything" option. */
  solid?: boolean;
}

/** A row of single-choice chips, such as the authorization status filter above the map, the list and the events. */
export function StatusChips({ label, options, value, onChange, className }: { label: string; options: StatusChip[]; value: string; onChange: (value: string) => void; className?: string }) {
  return <div role="group" aria-label={label} className={cn("flex flex-wrap items-center gap-1.5", className)}>
    <span aria-hidden="true" className="mr-0.5 text-[10.5px] font-semibold uppercase tracking-[0.1em] text-muted-foreground">Show</span>
    {options.map(option => {
      const active = value === option.value, solid = active && option.solid;
      return <button key={option.value || option.label} type="button" aria-pressed={active} aria-label={option.count === undefined ? undefined : `${option.label} ${option.count ?? ""}`.trim()} onClick={() => onChange(option.value)}
        className={solid ? cn(pillClass, "border-primary bg-primary text-primary-foreground") : chipClass(active)}>
        {option.dot ? <i aria-hidden="true" className="size-2 rounded-full" style={{ background: option.dot }}/> : null}
        {option.label}
        {option.count === undefined ? null : <em className={cn("not-italic tabular-nums", solid ? "text-primary-foreground" : "text-muted-foreground")}>{option.count === null ? "—" : option.count.toLocaleString("en-US")}</em>}
      </button>;
    })}
  </div>;
}
