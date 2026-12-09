import type { ReactNode } from "react";
import { Check } from "lucide-react";
import { Card } from "@/components/ui/card";
import { cn } from "@/lib/utils";

/**
 * A call to action with room to explain itself: a short label, a title, what it does in a few
 * points, and its action at the bottom. Anything the action produces (results, notices) goes in
 * `children`. Two of them sit side by side on the Overview and stay the same height.
 */
export function FeatureCard({ id, eyebrow, title, description, points, actions, done, className, children }: {
  id?: string;
  /** A few words above the title, such as where to begin. */
  eyebrow?: string;
  title: string;
  description: ReactNode;
  points?: string[];
  actions: ReactNode;
  /** Shows a small "Done" mark beside the title. */
  done?: boolean;
  className?: string;
  children?: ReactNode;
}) {
  return <Card id={id} className={cn("h-full scroll-mt-4 gap-0 p-0", className)}>
    <div className="flex h-full flex-col p-6">
      {eyebrow ? <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-primary">{eyebrow}</p> : null}
      <h2 className={cn("flex flex-wrap items-center gap-2 text-lg font-semibold tracking-tight", eyebrow && "mt-1.5")}>
        {title}
        {done ? <span className="inline-flex items-center gap-1 rounded-full border border-pass/30 bg-pass/10 px-2 py-0.5 text-[11px] font-semibold text-pass"><Check aria-hidden="true" className="size-3" />Done</span> : null}
      </h2>
      <p className="mt-1.5 text-sm leading-relaxed text-muted-foreground">{description}</p>
      {points?.length ? <ul className="mt-5 space-y-2.5 text-sm">
        {points.map(text => <li key={text} className="flex items-start gap-2.5">
          <Check aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-primary" />
          <span className="leading-snug text-foreground/90">{text}</span>
        </li>)}
      </ul> : null}
      <div className="mt-auto flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-border pt-5 [&:not(:first-child)]:mt-6">{actions}</div>
      {children ? <div className="mt-4 space-y-2 empty:hidden">{children}</div> : null}
    </div>
  </Card>;
}
