"use client";

import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { cn } from "@/lib/utils";

export interface TocSection { id: string; title: string }

const reduced = () => typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

/**
 * Scroll-spy and smooth scrolling for a panel made of `[data-sec="<id>"]` sections.
 *
 * - The active title is the last section whose top has passed the top edge (the last one at the bottom).
 * - A spacer at the end lets every section, even a short last one, scroll to the top.
 * - Choosing a title marks it active at once and pauses tracking until the scroll settles; a wheel, touch or key
 *   press releases it immediately, so the highlight never fights the click or the reader.
 */
export function useSectionSpy(ids: string[]) {
  const scroller = useRef<HTMLDivElement>(null);
  const [active, setActive] = useState(ids[0] ?? "");
  const [pad, setPad] = useState(0);
  const locked = useRef(false), timer = useRef<number | undefined>(undefined);
  const key = ids.join("|");

  const section = useCallback((id: string) => scroller.current?.querySelector<HTMLElement>(`[data-sec="${id}"]`) ?? null, []);
  const spy = useCallback(() => {
    const el = scroller.current; if (!el || !ids.length) return;
    let current = ids[0];
    for (const id of ids) { const target = section(id); if (target && target.offsetTop <= el.scrollTop + 24) current = id; }
    if (el.scrollTop + el.clientHeight >= el.scrollHeight - 2) current = ids[ids.length - 1];
    setActive(current);
  }, [ids, section]);

  useLayoutEffect(() => {
    const el = scroller.current, last = ids.length ? section(ids[ids.length - 1]) : null; if (!el || !last) return;
    const measure = () => setPad(Math.max(0, el.clientHeight - last.offsetHeight - 16));
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el); observer.observe(last);
    return () => observer.disconnect();
  }, [key]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => () => window.clearTimeout(timer.current), []);

  const release = useCallback(() => { locked.current = false; window.clearTimeout(timer.current); }, []);
  const onScroll = useCallback(() => {
    if (!locked.current) { spy(); return; }
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => { locked.current = false; }, 140);
  }, [spy]);
  const go = useCallback((id: string) => {
    const el = scroller.current, target = section(id); if (!el || !target) return;
    const folded = target instanceof HTMLDetailsElement ? target : target.querySelector("details");
    if (folded) folded.open = true;
    setActive(id); locked.current = true;
    window.clearTimeout(timer.current);
    el.scrollTo({ top: Math.max(0, target.offsetTop - 8), behavior: reduced() ? "auto" : "smooth" });
    timer.current = window.setTimeout(() => { locked.current = false; }, 900);
  }, [section]);

  return {
    scroller, active: ids.includes(active) ? active : ids[0] ?? "", pad, go,
    scrollProps: { onScroll, onWheel: release, onTouchStart: release, onKeyDown: release, onPointerDown: release },
  };
}

/** The contents rail: titles with one indicator that slides to the active one. */
export function TocRail({ sections, active, onGo, className }: { sections: TocSection[]; active: string; onGo: (id: string) => void; className?: string }) {
  const nav = useRef<HTMLElement>(null);
  const [bar, setBar] = useState({ top: 0, height: 0 });
  useLayoutEffect(() => {
    const button = nav.current?.querySelector<HTMLElement>(`[data-toc="${active}"]`);
    if (button) setBar({ top: button.offsetTop + 6, height: Math.max(8, button.offsetHeight - 12) });
  }, [active, sections]);
  return <nav ref={nav} aria-label="Sections" className={cn("relative flex w-32 shrink-0 flex-col gap-0.5 overflow-y-auto border-l border-border bg-[#f1f2f6] px-2 pb-2 pt-10 select-none max-[900px]:hidden dark:bg-muted", className)}>
    <span className="absolute left-4 top-3.5 text-[10px] text-muted-foreground">sections · {sections.length}</span>
    <span aria-hidden="true" className="absolute bottom-3 left-3.5 top-11 w-px bg-border"/>
    <span aria-hidden="true" className="absolute left-[13px] w-0.5 rounded-full bg-primary transition-[top,height] duration-200 ease-out motion-reduce:transition-none" style={{ top: bar.top, height: bar.height }}/>
    {sections.map(section => <button key={section.id} type="button" data-toc={section.id} aria-current={active === section.id ? "true" : undefined} onClick={() => onGo(section.id)}
      className={cn("relative min-h-7 rounded-md py-1.5 pl-6 pr-2 text-left text-xs leading-snug transition-colors hover:bg-card/60 hover:text-foreground focus-visible:outline-2 focus-visible:outline-primary", active === section.id ? "font-medium text-primary" : "text-muted-foreground")}>
      {section.title}
    </button>)}
  </nav>;
}

/**
 * A drawer body made of titled sections with the contents rail beside it: the scroller, the spacer that
 * lets short last sections reach the top, and the rail, wired together. Each section's `body` is wrapped
 * in an element the rail scrolls to.
 */
export function SectionedPanel({ sections, className, header }: { sections: Array<TocSection & { body: ReactNode }>; className?: string; header?: ReactNode }) {
  const { scroller, active, pad, go, scrollProps } = useSectionSpy(sections.map(section => section.id));
  return <div className="flex min-h-0 flex-1">
    <div ref={scroller} {...scrollProps} className={cn("custom-scrollbar relative min-w-0 flex-1 overflow-y-auto", className)}>
      {header}
      {sections.map(section => <div key={section.id} data-sec={section.id} className="scroll-mt-4">{section.body}</div>)}
      <div aria-hidden="true" style={{ height: pad }}/>
    </div>
    <TocRail sections={sections} active={active} onGo={go}/>
  </div>;
}
