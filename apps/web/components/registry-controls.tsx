"use client";

import { Check, X } from "lucide-react";

import { Badge } from "./ui/badge";
import { DecisionSource } from "./ui/decision-source";
import { Button } from "./ui/button";
import { DecisionSwitch, decisionState } from "./ui/decision-switch";

export const SANCTION_OPTIONS = [
  { value: "all", label: "All sanction statuses" },
  { value: "sanctioned", label: "Sanctioned" },
  { value: "unsanctioned", label: "Unsanctioned" },
  { value: "undecided", label: "Authorization Queue" },
];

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
  /** Tally's built-in decision or one a person made; nothing when there is no decision. */
  source?: "default" | "you" | null;
}) {
  const value = decisionState(sanctioned);
  const subject = name ? ` ${name}` : "";
  return (
    <div className="flex min-w-[160px] flex-col items-end gap-1">
      <div className="flex items-center justify-end gap-2">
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
        <Badge
          variant={sanctioned === true ? "success" : sanctioned === false ? "destructive" : "warning"}
          className="min-w-[92px] justify-center whitespace-nowrap"
        >
          {sanctioned === true ? "Sanctioned" : sanctioned === false ? "Unsanctioned" : "Authorization Queue"}
        </Badge>
      </div>
      {sanctioned !== null && !pending ? <DecisionSource source={source} /> : null}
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
