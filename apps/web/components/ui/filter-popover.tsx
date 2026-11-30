"use client";

import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { SlidersHorizontal } from "lucide-react";
import { chipClass } from "@/components/ui/status-chips";
import { cn } from "@/lib/utils";

/**
 * The "Filters" pill and the panel it opens, shared by every toolbar. Closes on an outside click or Escape;
 * dropdown menus inside it render in a portal, so a click in one does not count as outside. Children get a
 * `close` function for an Apply or Done button.
 */
export function FilterPopover({ count, label = "Filters", panelLabel = "More filters", panelId, className, children }: {
  /** How many filters are on; shown as a badge. */
  count: number;
  label?: string;
  panelLabel?: string;
  panelId?: string;
  className?: string;
  children: (close: () => void) => ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const panel = useRef<HTMLDivElement>(null), trigger = useRef<HTMLButtonElement>(null);
  const generated = useId(), id = panelId ?? generated;
  // Open towards the right, but pin to the trigger's right edge when that would run off the screen.
  useLayoutEffect(() => {
    const el = panel.current; if (!open || !el || getComputedStyle(el).position === "fixed") return;
    el.style.left = ""; el.style.right = "";
    if (el.getBoundingClientRect().right > window.innerWidth - 8) { el.style.left = "auto"; el.style.right = "0"; }
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const outside = (event: MouseEvent) => {
      const target = event.target as Element;
      if (panel.current?.contains(target) || trigger.current?.contains(target) || target.closest?.("[data-filter-menu]")) return;
      setOpen(false);
    };
    const escape = (event: KeyboardEvent) => { if (event.key === "Escape" && !document.querySelector("[data-filter-menu]")) { setOpen(false); trigger.current?.focus(); } };
    document.addEventListener("mousedown", outside); document.addEventListener("keydown", escape);
    return () => { document.removeEventListener("mousedown", outside); document.removeEventListener("keydown", escape); };
  }, [open]);
  return <div className="relative">
    <button ref={trigger} type="button" aria-expanded={open} aria-controls={open ? id : undefined} onClick={() => setOpen(value => !value)} className={chipClass(count > 0)}>
      <SlidersHorizontal aria-hidden="true" className="size-3.5"/>{label}
      {count ? <em className="grid min-w-[18px] place-items-center rounded-full bg-primary px-1 text-[11px] not-italic text-primary-foreground">{count}</em> : null}
    </button>
    {open ? <div ref={panel} id={id} role="group" aria-label={panelLabel}
      className={cn("absolute left-0 z-30 mt-2 w-[min(22rem,calc(100vw-2rem))] space-y-3 rounded-xl border border-border bg-card p-4 text-sm shadow-lg max-sm:fixed max-sm:inset-x-4 max-sm:w-auto", className)}>
      {children(() => setOpen(false))}
    </div> : null}
  </div>;
}
