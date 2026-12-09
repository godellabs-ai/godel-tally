import { cn } from "@/lib/utils";

export type DecisionSourceValue = "default" | "you" | null | undefined;

/** Says who made a sanction decision: Tally's built-in default, or a person. It follows the decision, so it changes the moment someone decides. */
export function DecisionSource({ source, className }: { source: DecisionSourceValue; className?: string }) {
  if (source !== "default" && source !== "you") return null;
  const isDefault = source === "default";
  return <span
    title={isDefault ? "Tally's built-in decision. It changes to \"Set by you\" when someone decides." : "Someone on your team made or changed this decision."}
    className={cn("inline-flex shrink-0 items-center rounded border px-1.5 py-px text-[10px] font-medium leading-4 whitespace-nowrap", isDefault ? "border-border bg-muted/50 text-muted-foreground" : "border-primary/30 bg-primary/10 text-primary", className)}>
    {isDefault ? "Tally default" : "Set by you"}
  </span>;
}
