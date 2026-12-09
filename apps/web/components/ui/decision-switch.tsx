"use client";

import * as React from "react";
import { Check, Flag, LoaderCircle, X } from "lucide-react";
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
// The thumb slides to the chosen place and takes its colour; the track tints to match.
const thumb = { unsanctioned: "bg-destructive", awaiting: "bg-amber-500", sanctioned: "bg-pass" } as const;
const track = {
  unsanctioned: "border-destructive/30 bg-destructive/10",
  awaiting: "border-amber-500/40 bg-amber-500/10",
  sanctioned: "border-pass/30 bg-pass/10",
} as const;

/**
 * One control for a decision, used wherever a decision is made: ✕ unsanctioned, flag awaiting a
 * decision, ✓ sanctioned. The thumb slides between them. A place can be locked with a reason,
 * and `labels` names each button for assistive technology.
 */
export function DecisionSwitch({ value, onChange, pending = false, disabled = false, locked, labels, name, className }: {
  value: DecisionState;
  onChange: (next: DecisionState) => void;
  /** Shows a spinner on the thumb while a change is being saved. */
  pending?: boolean;
  disabled?: boolean;
  /** Places that cannot be chosen here, with the reason shown as a tooltip. */
  locked?: Partial<Record<DecisionState, string>>;
  /** Accessible name of each button; defaults to the state's name. */
  labels?: Partial<Record<DecisionState, string>>;
  name?: string;
  className?: string;
}) {
  const refs = React.useRef<Record<DecisionState, HTMLButtonElement | null>>({ unsanctioned: null, awaiting: null, sanctioned: null });
  const index = order.indexOf(value);
  const free = (state: DecisionState) => !disabled && !pending && state !== value && !locked?.[state];

  function move(from: number, step: number) {
    for (let i = from + step; i >= 0 && i < order.length; i += step) {
      const state = order[i]!;
      if (free(state)) { refs.current[state]?.focus(); onChange(state); return; }
    }
  }

  return <div role="radiogroup" aria-label={name ? `Decision for ${name}` : "Decision"} aria-busy={pending || undefined}
    className={cn("relative inline-grid shrink-0 grid-cols-3 rounded-full border p-0.5 transition-colors duration-300", track[value], disabled && "opacity-60", className)}
    onClick={event => event.stopPropagation()}>
    <span aria-hidden="true"
      className={cn("pointer-events-none absolute left-0.5 top-0.5 grid size-7 place-items-center rounded-full text-white shadow-sm transition-[transform,background-color] duration-300 ease-[cubic-bezier(0.34,1.4,0.64,1)] motion-reduce:transition-none", thumb[value])}
      style={{ transform: `translateX(${index * 100}%)` }}>
      {pending ? <LoaderCircle className="size-3.5 animate-spin" /> : null}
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
        }}
        className={cn("relative z-10 grid size-7 place-items-center rounded-full transition-colors duration-200 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-primary disabled:cursor-default",
          on ? "text-white" : "text-muted-foreground hover:text-foreground", !on && locked?.[state] && "opacity-40")}>
        {on && pending ? null : <Icon aria-hidden="true" strokeWidth={on ? 2.75 : 2} className={cn("size-3.5 transition-transform duration-300", on && "scale-110", state === "awaiting" && on && "fill-current")} />}
      </button>;
    })}
  </div>;
}
