"use client";

import * as React from "react";
import { Check, Flag, X } from "lucide-react";
import { cn } from "@/lib/utils";

/** The three places a decision can be: not allowed, waiting for someone to decide, allowed. */
export type DecisionState = "unsanctioned" | "awaiting" | "sanctioned";

/** `flagged` waits in the queue whatever it was decided as; no decision waits there too. */
export function decisionState(sanctioned: boolean | null | undefined, flagged = false): DecisionState {
  return flagged || sanctioned === null || sanctioned === undefined ? "awaiting" : sanctioned ? "sanctioned" : "unsanctioned";
}

const order: DecisionState[] = ["unsanctioned", "awaiting", "sanctioned"];
const icons = { unsanctioned: X, awaiting: Flag, sanctioned: Check } as const;
const words = { unsanctioned: "Unsanctioned", awaiting: "Awaiting decision", sanctioned: "Sanctioned" } as const;
const thumbIcon = { unsanctioned: "i-x", awaiting: "i-flag", sanctioned: "i-check" } as const;

/**
 * One small control for a decision, used wherever a decision is made: ✕ unsanctioned, flag
 * awaiting a decision, ✓ sanctioned. The thumb slides between them (styles: `.tri` in
 * globals.css). Its size never changes, whatever its state. A place can be locked with a reason,
 * and `labels` names each button for assistive technology.
 */
export function DecisionSwitch({ value, onChange, pending = false, disabled = false, locked, labels, name, className }: {
  value: DecisionState;
  onChange: (next: DecisionState) => void;
  /** Dims the control while a change is being saved; it keeps its size. */
  pending?: boolean;
  disabled?: boolean;
  /** Places that cannot be chosen here, with the reason shown as a tooltip. */
  locked?: Partial<Record<DecisionState, string>>;
  /** Accessible name of each button; defaults to the state's name. */
  labels?: Partial<Record<DecisionState, string>>;
  name?: string;
  className?: string;
}) {
  const root = React.useRef<HTMLDivElement>(null);
  const refs = React.useRef<Record<DecisionState, HTMLButtonElement | null>>({ unsanctioned: null, awaiting: null, sanctioned: null });
  const free = (state: DecisionState) => !disabled && !pending && state !== value && !locked?.[state];
  // Animations switch on after the first paint, so nothing plays when a page loads.
  React.useEffect(() => {
    const frame = requestAnimationFrame(() => requestAnimationFrame(() => root.current?.classList.add("ready")));
    return () => cancelAnimationFrame(frame);
  }, []);

  function move(from: number, step: number) {
    for (let i = from + step; i >= 0 && i < order.length; i += step) {
      const state = order[i]!;
      if (free(state)) { refs.current[state]?.focus(); onChange(state); return; }
    }
  }

  return <div ref={root} role="radiogroup" aria-label={name ? `Decision for ${name}` : "Decision"} aria-busy={pending || undefined}
    data-state={value} data-busy={pending || disabled || undefined} className={cn("tri", className)} onClick={event => event.stopPropagation()}>
    <span className="thumb" aria-hidden="true">
      {order.map(state => { const Icon = icons[state]; return <Icon key={state} className={thumbIcon[state]} strokeWidth={2.6} />; })}
    </span>
    {order.map((state, position) => {
      const Icon = icons[state];
      const on = state === value;
      return <button key={state} ref={node => { refs.current[state] = node; }} type="button" role="radio" aria-checked={on}
        aria-label={labels?.[state] ?? words[state]} title={locked?.[state] ?? words[state]}
        tabIndex={on ? 0 : -1} disabled={!on && !free(state)}
        onClick={() => { if (free(state)) onChange(state); }}
        onKeyDown={event => {
          if (event.key === "ArrowRight" || event.key === "ArrowDown") { event.preventDefault(); move(position, 1); }
          if (event.key === "ArrowLeft" || event.key === "ArrowUp") { event.preventDefault(); move(position, -1); }
        }}>
        <Icon aria-hidden="true" strokeWidth={2.4} />
      </button>;
    })}
  </div>;
}
