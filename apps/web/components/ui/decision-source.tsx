"use client";

import { CircleHelp } from "lucide-react";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

export type DecisionSourceValue = "default" | "you" | null | undefined;

/**
 * A small "?" that says a decision is still Tally's built-in one. It shows nothing once a person
 * has decided, and it always takes the same room, so a row never changes size when it appears or goes.
 */
export function DecisionSource({ source, className }: { source: DecisionSourceValue; className?: string }) {
  const isDefault = source === "default";
  return <span className={cn("inline-grid size-4 shrink-0 place-items-center", className)}>
    {isDefault ? <TooltipProvider delayDuration={100}>
      <Tooltip>
        <TooltipTrigger asChild>
          <span tabIndex={0} role="img" aria-label="Tally's default decision"
            className="grid size-4 cursor-help place-items-center rounded-full text-muted-foreground/70 transition-colors hover:text-foreground focus-visible:outline-2 focus-visible:outline-primary">
            <CircleHelp aria-hidden="true" className="size-3.5" />
          </span>
        </TooltipTrigger>
        <TooltipContent side="top" className="max-w-56 text-center leading-snug">This is Tally&apos;s default decision. It changes when you decide.</TooltipContent>
      </Tooltip>
    </TooltipProvider> : null}
  </span>;
}
