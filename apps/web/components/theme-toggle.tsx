"use client";

import { useEffect, useState } from "react";
import { flushSync } from "react-dom";
import { Moon, Sun } from "lucide-react";

import { useTallyTheme } from "@/components/theme-provider";

export function ThemeToggle() {
  const { theme, setTheme } = useTallyTheme();
  const [mounted, setMounted] = useState(false);

  // Hydration-safe client readiness flag; rendering before mount would expose
  // a server/client theme mismatch.
  // eslint-disable-next-line react-hooks/set-state-in-effect
  useEffect(() => setMounted(true), []);
  const dark = theme === "dark";

  return (
    <button
      type="button"
      aria-label="Toggle color theme"
      onClick={(event) => {
        const next = dark ? "light" : "dark";
        const rect = event.currentTarget.getBoundingClientRect();
        const x = rect.left + rect.width / 2, y = rect.top + rect.height / 2;
        const radius = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
        const start = (document as Document & { startViewTransition?: (update: () => void) => { ready: Promise<void> } }).startViewTransition;
        if (!start || matchMedia("(prefers-reduced-motion: reduce)").matches) { setTheme(next); return; }
        const transition = start.call(document, () => flushSync(() => setTheme(next)));
        void transition.ready.then(() => document.documentElement.animate(
          { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${radius}px at ${x}px ${y}px)`] },
          { duration: 650, easing: "cubic-bezier(.4,0,.2,1)", pseudoElement: "::view-transition-new(root)" },
        )).catch(() => undefined);
      }}
      className="inline-flex size-8 items-center justify-center rounded-md border border-border bg-card text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      <span className="relative size-4"><Sun className={`absolute inset-0 size-4 transition-all duration-500 ${mounted && dark ? "rotate-0 scale-100 opacity-100" : "-rotate-90 scale-0 opacity-0"}`} /><Moon className={`absolute inset-0 size-4 transition-all duration-500 ${mounted && dark ? "rotate-90 scale-0 opacity-0" : "rotate-0 scale-100 opacity-100"}`} /></span>
    </button>
  );
}
