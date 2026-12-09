import type { ComponentType, ReactNode } from "react";
import { Check } from "lucide-react";
import { Card } from "@/components/ui/card";
import { cn } from "@/lib/utils";

type Icon = ComponentType<{ className?: string }>;

/**
 * A call to action with room to explain itself: an icon, a title, what it does in a few points,
 * and its action at the bottom. `card` is the size for a pair on the Overview; `hero` is the
 * large one for the Start page. Anything the action produces (results, notices) goes in `children`.
 */
export function FeatureCard({ id, icon: Icon, title, description, points, actions, done, size = "card", className, children }: {
  id?: string;
  icon: Icon;
  title: string;
  description: ReactNode;
  points?: Array<{ icon?: Icon; text: string }>;
  actions: ReactNode;
  /** Shows a small "Done" mark beside the title. */
  done?: boolean;
  size?: "card" | "hero";
  className?: string;
  children?: ReactNode;
}) {
  const hero = size === "hero";
  return <Card id={id} className={cn("scroll-mt-4 gap-0 p-0", hero ? "border-primary/30 bg-gradient-to-br from-primary/[0.07] via-card to-card shadow-sm shadow-primary/10" : "h-full", className)}>
    <div className={cn("flex h-full flex-col", hero ? "p-6 md:p-8" : "p-5 md:p-6")}>
      <div className={cn(hero ? "md:flex md:items-start md:gap-6" : "flex flex-1 flex-col")}>
        <span className={cn("grid shrink-0 place-items-center rounded-xl bg-primary/10 text-primary", hero ? "size-14 rounded-2xl bg-primary text-primary-foreground shadow-md shadow-primary/25" : "size-11")}>
          <Icon className={hero ? "size-7" : "size-5"} />
        </span>
        <div className={cn("min-w-0", hero ? "mt-4 flex-1 md:mt-0" : "mt-4 flex flex-1 flex-col")}>
          <h2 className={cn("flex flex-wrap items-center gap-2 font-semibold tracking-tight", hero ? "text-2xl" : "text-base")}>
            {title}
            {done ? <span className="inline-flex items-center gap-1 rounded-full border border-pass/30 bg-pass/10 px-2 py-0.5 text-[11px] font-semibold text-pass"><Check aria-hidden="true" className="size-3" />Done</span> : null}
          </h2>
          <p className={cn("mt-1.5 leading-relaxed text-muted-foreground", hero ? "max-w-2xl text-[15px]" : "text-sm")}>{description}</p>
          {points?.length ? <ul className={cn("mt-4 gap-x-6 gap-y-2.5 text-sm", hero ? "grid sm:grid-cols-2" : "space-y-2.5")}>
            {points.map(({ icon: PointIcon = Check, text }) => <li key={text} className="flex items-start gap-2.5 text-foreground/90">
              <span aria-hidden="true" className="mt-0.5 grid size-5 shrink-0 place-items-center rounded-full bg-primary/10 text-primary"><PointIcon className="size-3" /></span>
              <span className="leading-snug">{text}</span>
            </li>)}
          </ul> : null}
          <div className={cn("flex flex-wrap items-center gap-x-4 gap-y-2", hero ? "mt-6" : "mt-auto pt-6")}>{actions}</div>
        </div>
      </div>
      {children ? <div className="mt-4 space-y-2 empty:hidden">{children}</div> : null}
    </div>
  </Card>;
}
