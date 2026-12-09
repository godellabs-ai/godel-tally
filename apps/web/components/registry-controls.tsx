"use client";

import { Check, X } from "lucide-react";

import { DecisionSource } from "./ui/decision-source";
import { Button } from "./ui/button";
import { cn } from "@/lib/utils";
import { DecisionSwitch, decisionState, type DecisionState } from "./ui/decision-switch";

export const SANCTION_OPTIONS = [
  { value: "all", label: "All sanction statuses" },
  { value: "sanctioned", label: "Sanctioned" },
  { value: "unsanctioned", label: "Unsanctioned" },
  { value: "undecided", label: "Authorization Queue" },
];

/** The status as a compact, fixed-width pill, so a row never changes size when its decision does. */
export function StatusPill({ state, className }: { state: DecisionState; className?: string }) {
  const tone = state === "sanctioned" ? "border-pass/30 bg-pass/10 text-pass" : state === "unsanctioned" ? "border-destructive/30 bg-destructive/10 text-destructive" : "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300";
  return <span className={cn("inline-flex h-6 w-[6.75rem] shrink-0 items-center justify-center rounded-full border px-2 text-[11px] font-semibold leading-none whitespace-nowrap transition-colors duration-300", tone, className)}>
    {state === "sanctioned" ? "Sanctioned" : state === "unsanctioned" ? "Unsanctioned" : "Awaiting decision"}
  </span>;
}

export function SanctionSwitch({
  sanctioned,
  pending,
  readOnly,
  onChange,
  onAwaiting,
  name,
  source,
}: {
  sanctioned: boolean | null;
  pending: boolean;
  readOnly: boolean;
  onChange: (value: boolean) => void;
  /** Return it to the queue with no decision. Without it the middle place only shows the state. */
  onAwaiting?: () => void;
  /** What the decision is about, for the buttons' accessible names. */
  name?: string;
  /** Tally's built-in decision or one a person made; the "?" shows only for the built-in one. */
  source?: "default" | "you" | null;
}) {
  const value = decisionState(sanctioned);
  const subject = name ? ` ${name}` : "";
  return (
    <div className="flex items-center justify-end gap-2.5">
      {!readOnly ? (
        <DecisionSwitch
          value={value}
          pending={pending}
          name={name}
          labels={{ unsanctioned: `Unsanction${subject}`, awaiting: `Return${subject} to the authorization queue`, sanctioned: `Sanction${subject}` }}
          locked={onAwaiting ? undefined : { awaiting: "Not decided yet. Choose ✕ or ✓." }}
          onChange={next => { if (next === "awaiting") onAwaiting?.(); else onChange(next === "sanctioned"); }}
        />
      ) : null}
      <StatusPill state={value} />
      <DecisionSource source={sanctioned === null ? null : source} />
    </div>
  );
}

export function RegistrySelectionActions({
  count,
  itemsName,
  pending,
  onApply,
}: {
  count: number;
  itemsName: string;
  pending: boolean;
  onApply: (sanctioned: boolean) => void;
}) {
  return (
    <div className="flex flex-1 flex-wrap items-center justify-between gap-3">
      <span className="text-xs font-bold text-primary">{count} {itemsName} selected</span>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          size="sm"
          variant="outline"
          disabled={pending}
          onClick={() => onApply(true)}
          className="h-8 gap-1.5 text-xs font-bold text-emerald-600 dark:text-emerald-400"
        >
          <Check className="size-3.5" /> Sanction selected
        </Button>
        <Button
          size="sm"
          variant="outline"
          disabled={pending}
          onClick={() => onApply(false)}
          className="h-8 gap-1.5 text-xs font-bold text-red-600 dark:text-red-400"
        >
          <X className="size-3.5" /> Unsanction selected
        </Button>
      </div>
    </div>
  );
}
