"use client";
import { useEffect, useState, type ComponentType } from "react";
import Link from "next/link";
import { ArrowRight, BookOpen, Bot, Cable, Check, ExternalLink, Laptop, LayoutDashboard, Library, MessagesSquare, Newspaper, ShieldCheck } from "lucide-react";
import { useCurrentUser } from "@/lib/current-user";
import { getOverviewSummary, getTallyConnectors, tallyFetch } from "@/lib/tally";
import { startSteps, type StartFacts } from "@/lib/start-progress";
import { LocalHostScan } from "./local-host-scan";
import { cn } from "@/lib/utils";

type Icon = ComponentType<{ className?: string }>;

/** Look and icon of each step; what the steps say and when they are done lives in `lib/start-progress`. */
const looks: Record<string, { icon: Icon; tint: string }> = {
  connect: { icon: Cable, tint: "from-violet-500 to-indigo-500" },
  scan: { icon: Laptop, tint: "from-sky-500 to-cyan-500" },
  review: { icon: LayoutDashboard, tint: "from-emerald-500 to-teal-500" },
  decide: { icon: Bot, tint: "from-amber-500 to-orange-500" },
};

const resources: Array<{ label: string; text: string; href: string; icon: Icon }> = [
  { label: "Documentation", text: "Install and configure Tally", href: "https://godel-labs.ai/docs/tally/installation", icon: BookOpen },
  { label: "Blog", text: "Guides, news and best practices", href: "https://godel-labs.ai/blog", icon: Newspaper },
  { label: "Community", text: "Ask questions and share feedback", href: "https://discord.com/invite/HGXeCxJ532", icon: MessagesSquare },
];

/** What a member can do in the console, one card each. */
const memberAreas: Array<{ title: string; text: string; href: string; cta: string; icon: Icon; tint: string }> = [
  { title: "See your AI estate", text: "A map, list and event stream of the AI your organization uses, and who uses it.", href: "/", cta: "Open Overview", icon: LayoutDashboard, tint: "from-emerald-500 to-teal-500" },
  { title: "Review providers and models", text: "See what is sanctioned and what is awaiting a decision in the AI Registry.", href: "/registry", cta: "Open AI Registry", icon: Library, tint: "from-amber-500 to-orange-500" },
  { title: "Check your sources", text: "See which discovery sources feed Tally and when they last reported.", href: "/connectors", cta: "Open Connectors", icon: Cable, tint: "from-violet-500 to-indigo-500" },
];

const guide = [
  { title: "Read the map first", text: "Overview groups AI by where it runs. Click any item to see its evidence, who uses it and when it was last seen." },
  { title: "Decisions are ✕, flag or ✓", text: "✕ marks unsanctioned, ✓ marks sanctioned, and the flag holds an item in Awaiting decision until someone chooses. Tally records the decision; it does not block traffic." },
  { title: "Need a new source scanned?", text: "Ask an administrator to connect a source, or run tally scan in a terminal on a computer you want covered." },
];

/** Smooth, organic closed contour around the origin; outer lines stretch and wobble more, like a topographic map. */
function contour(index: number) {
  const base = 26 + index * 30, wobble = 0.1 + index * 0.012, steps = 140;
  const points = Array.from({ length: steps }, (_, step) => {
    const angle = step / steps * Math.PI * 2;
    const shape = 1 + wobble * Math.sin(2 * angle + 0.6 + index * 0.05) + wobble * 0.7 * Math.sin(3 * angle + 1.8) + wobble * 0.4 * Math.sin(5 * angle + 0.3 + index * 0.08);
    return [840 + Math.cos(angle) * base * shape * (1 + index * 0.028), 215 + Math.sin(angle) * base * shape * 0.86] as const;
  });
  return `M${points.map(([x, y]) => `${x.toFixed(1)} ${y.toFixed(1)}`).join("L")}Z`;
}
const contours = Array.from({ length: 16 }, (_, index) => contour(index));

/** Faint topographic lines that fade out before the text, over a fine grain. Decorative only. */
export function Contours() {
  return <>
    <svg aria-hidden="true" className="pointer-events-none absolute inset-0 h-full w-full [mask-image:linear-gradient(to_left,black_5%,rgb(0_0_0/0.55)_38%,transparent_72%)]" viewBox="0 0 1000 420" preserveAspectRatio="xMaxYMid slice">
      <g fill="none" stroke="#fff" strokeOpacity="0.2" strokeWidth="1">{contours.map((d, index) => <path key={index} d={d}/>)}</g>
    </svg>
    <svg aria-hidden="true" className="pointer-events-none absolute inset-0 h-full w-full" preserveAspectRatio="none">
      <defs><filter id="start-grain" x="0" y="0" width="100%" height="100%"><feTurbulence type="fractalNoise" baseFrequency="0.9" numOctaves="2" stitchTiles="stitch"/><feColorMatrix values="0 0 0 0 1  0 0 0 0 1  0 0 0 0 1  0 0 0 0.55 0"/></filter></defs>
      <rect width="100%" height="100%" filter="url(#start-grain)" opacity="0.12"/>
    </svg>
  </>;
}

/** Progress ring for the setup steps. */
function Ring({ value, label }: { value: number; label: string }) {
  const r = 26, c = 2 * Math.PI * r;
  return <div className="relative grid size-[72px] shrink-0 place-items-center" role="img" aria-label={label}>
    <svg viewBox="0 0 64 64" className="absolute inset-0 -rotate-90"><circle cx="32" cy="32" r={r} fill="none" stroke="#fff" strokeOpacity="0.25" strokeWidth="6"/><circle cx="32" cy="32" r={r} fill="none" stroke="#fff" strokeWidth="6" strokeLinecap="round" strokeDasharray={c} strokeDashoffset={c * (1 - value / 100)} className="transition-[stroke-dashoffset] duration-700"/></svg>
    <span className="text-sm font-bold tabular-nums text-white">{value}%</span>
  </div>;
}

/** A guided starting point: a hero with the next action, clickable setup steps, and a short orientation. */
export function StartPage() {
  const user = useCurrentUser();
  const admin = user?.role === "admin";
  const [facts, setFacts] = useState<Omit<StartFacts, "admin">>({ connectors: null, inventoryTotal: null, decided: null });
  const [revision, setRevision] = useState(0);

  // Progress is read from the server on every visit; nothing is tracked in the browser.
  useEffect(() => {
    let active = true;
    const set = (patch: Partial<typeof facts>) => { if (active) setFacts(current => ({ ...current, ...patch })); };
    void getTallyConnectors().then(data => set({ connectors: data?.items ?? [] })).catch(() => {});
    void getOverviewSummary().then(data => set({ decided: data ? data.sanctioned + data.unsanctioned : null })).catch(() => {});
    void tallyFetch("/ai-inventory?limit=1", { cache: "no-store" })
      .then(async response => set({ inventoryTotal: response.ok ? ((await response.json()) as { total?: number }).total ?? 0 : null })).catch(() => {});
    return () => { active = false; };
  }, [revision]);

  // Scanning is not one of the steps; it is a button above them.
  const visible = startSteps({ ...facts, admin }).filter(step => step.id !== "scan");
  const connected = facts.connectors?.filter(item => !item.sample).length ?? 0;
  const isDone = (step: { done: boolean }) => step.done;
  const finished = visible.filter(isDone).length;
  const percent = Math.round(finished / visible.length * 100);
  const next = visible.find(step => !step.done);
  const name = user?.display_name?.split(" ")[0] || "";

  return <div className="mx-auto w-full max-w-[1120px] min-w-0 space-y-3.5 pb-0">
    <section aria-label="Welcome" className={cn("relative overflow-hidden rounded-3xl bg-[#5339d6] text-white shadow-lg shadow-primary/20")}>
      <Contours/>
      <div className={cn("relative p-7 md:p-10", !admin && "md:p-12")}>
        <div>
          {admin ? <div className="flex items-center gap-4">
            <Ring value={percent} label={`${finished} of ${visible.length} setup steps complete`}/>
            <div><p className="text-xs font-semibold uppercase tracking-[0.16em] text-white/70">Setup</p><p className="text-sm font-semibold">{finished} of {visible.length} steps complete</p></div>
          </div> : null}
          <h2 className={cn("text-3xl font-bold leading-[1.1] tracking-tight md:text-[40px]", admin ? "mt-5" : "md:text-[44px]")}>{name ? `Welcome, ${name}.` : "Welcome."}<span className="block text-white/85">See the AI your people use.</span></h2>
          <p className="mt-3 max-w-md text-[15px] leading-relaxed text-white/75">{admin ? "Connect a source and Tally maps your AI estate, shows who is using what, and lets you decide what is sanctioned." : "Tally maps your organization's AI estate and shows who is using what. Open the Overview to see what has been found."}</p>
          <div className="mt-6 flex flex-wrap items-center gap-3">
            <Link href={admin ? next?.href ?? "/" : "/"} className="inline-flex h-11 items-center gap-2 rounded-xl bg-white px-5 text-sm font-bold text-[#4a31c4] shadow-md transition hover:bg-white/90">{admin && next ? `Next: ${next.title}` : "Open Overview"}<ArrowRight aria-hidden="true" className="size-4"/></Link>
            {admin ? <Link href="/" className="inline-flex h-11 items-center rounded-xl border border-white/30 px-5 text-sm font-semibold text-white transition hover:bg-white/10">Skip to Overview</Link> : null}
          </div>
        </div>
      </div>
    </section>

    {admin ? <section aria-label="Scan this computer" className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-primary/25 bg-gradient-to-r from-primary/[0.08] via-card to-card px-5 py-4">
      <div>
        <h3 className="text-base font-bold tracking-tight">Scan this computer</h3>
        <p className="text-[13px] text-muted-foreground">Find the AI on this computer whenever you like. Nothing is scanned until you press the button.</p>
      </div>
      <LocalHostScan variant="step" isAdmin onScanned={() => setRevision(value => value + 1)}/>
    </section> : null}

    {admin ? <section aria-label="Getting started">
      <div className="mb-2 flex items-center justify-between gap-4 px-1">
        <h3 className="text-base font-bold tracking-tight">Getting started <span className="ml-1.5 text-[13px] font-medium text-muted-foreground">{finished} of {visible.length} done</span></h3>
      </div>
      <ol className={cn("grid gap-3 sm:grid-cols-2", visible.length >= 4 ? "lg:grid-cols-4" : visible.length === 3 ? "lg:grid-cols-3" : "lg:grid-cols-2")}>
        {visible.map((step, index) => {
          const complete = step.done;
          const look = looks[step.id];
          const current = next?.id === step.id;
          return <li key={step.id} className={cn("group relative flex flex-col rounded-2xl border bg-card p-3 transition hover:-translate-y-0.5 hover:shadow-md", current ? "border-primary/50 shadow-sm shadow-primary/10" : "border-border")}>
            <div className="flex items-center justify-between">
              <span className={cn("grid size-8 place-items-center rounded-lg bg-gradient-to-br text-white shadow-sm", look.tint)}><look.icon aria-hidden="true" className="size-4"/></span>
              <span aria-hidden="true" className={cn("grid size-5 place-items-center rounded-full border transition", complete ? "border-primary bg-primary text-primary-foreground" : "border-border text-transparent")}><Check className="size-3"/></span>
            </div>
            <p className="mt-2 text-[10px] font-bold uppercase tracking-[0.14em] text-muted-foreground">Step {index + 1}{complete ? " · Done" : ""}</p>
            <h4 className="mt-0.5 text-sm font-bold leading-snug"><Link href={step.href} className="outline-none after:absolute after:inset-0 after:rounded-2xl focus-visible:after:ring-2 focus-visible:after:ring-primary">{step.title}</Link></h4>
            <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{step.id === "connect" && complete ? `${connected} connected. ` : ""}{step.text}</p>
          </li>;
        })}
      </ol>
    </section> : null}

    {admin ? <>
    <div className="grid gap-5 lg:grid-cols-[1.6fr_1fr]">
      {admin ? <section aria-label="Upgrade to Gödel Gate" className="relative overflow-hidden rounded-2xl border border-primary/25 bg-gradient-to-br from-primary/[0.09] via-card to-card p-3.5">
        <div className="flex items-start gap-4">
          <span className="grid size-11 shrink-0 place-items-center rounded-xl bg-primary text-primary-foreground shadow-sm shadow-primary/30"><ShieldCheck aria-hidden="true" className="size-5"/></span>
          <div className="min-w-0 flex-1">
            <p className="text-xs font-semibold text-primary">Ready for more control?</p>
            <h3 className="mt-0.5 text-lg font-bold tracking-tight">Upgrade to Gödel Gate</h3>
            <p className="mt-1 max-w-lg text-[13px] leading-relaxed text-muted-foreground">Go from visibility to control. Discover, monitor and control AI agents, MCP servers and coding assistants across your fleet.</p>
            <Link href="/upgrade" className="mt-2.5 inline-flex h-9 items-center gap-2 rounded-lg bg-primary px-3.5 text-sm font-semibold text-primary-foreground transition hover:brightness-110">Upgrade to Gödel Gate<ArrowRight aria-hidden="true" className="size-4"/></Link>
          </div>
        </div>
      </section> : null}
      <section aria-label="Resources" className="rounded-2xl border border-border bg-card p-1.5">
        <ul>
          {resources.map(({ label, text, href, icon: Icon }) => <li key={href}>
            <a href={href} target="_blank" rel="noopener noreferrer" className="group flex items-center gap-3 rounded-xl px-3 py-1.5 transition hover:bg-accent/60">
              <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-primary/10 text-primary"><Icon aria-hidden="true" className="size-4"/></span>
              <span className="min-w-0 flex-1"><span className="block text-sm font-semibold">{label}</span><span className="block text-xs text-muted-foreground">{text}</span></span>
              <ExternalLink aria-hidden="true" className="size-4 shrink-0 text-muted-foreground transition group-hover:text-primary"/><span className="sr-only">(opens in a new tab)</span>
            </a>
          </li>)}
        </ul>
      </section>
    </div>
    </> : <>
    <section aria-label="What you can do">
      <h3 className="mb-2 px-1 text-base font-bold tracking-tight">What you can do</h3>
      <ul className="grid gap-3 md:grid-cols-3">
        {memberAreas.map(({ title, text, href, cta, icon: Icon, tint }) => <li key={href}>
          <Link href={href} className="group flex h-full flex-col rounded-2xl border border-border bg-card p-4 transition hover:-translate-y-0.5 hover:border-primary/40 hover:shadow-md">
            <span className={cn("grid size-10 place-items-center rounded-xl bg-gradient-to-br text-white shadow-sm", tint)}><Icon aria-hidden="true" className="size-5"/></span>
            <h4 className="mt-3 text-[15px] font-bold">{title}</h4>
            <p className="mt-1 text-[13px] leading-relaxed text-muted-foreground">{text}</p>
            <span className="mt-auto inline-flex items-center gap-1.5 pt-3 text-sm font-semibold text-primary">{cta}<ArrowRight aria-hidden="true" className="size-4 transition group-hover:translate-x-0.5"/></span>
          </Link>
        </li>)}
      </ul>
    </section>

    <div className="grid gap-5 lg:grid-cols-[1.4fr_1fr]">
      <section aria-label="How decisions work" className="rounded-2xl border border-border bg-card p-5">
        <h3 className="text-base font-bold tracking-tight">A quick guide</h3>
        <p className="mt-0.5 text-[13px] text-muted-foreground">Three things to know when you review AI in Tally.</p>
        <ol className="mt-4 space-y-3.5">
          {guide.map((item, index) => <li key={item.title} className="flex gap-3">
            <span aria-hidden="true" className="grid size-7 shrink-0 place-items-center rounded-full bg-primary/10 text-xs font-bold text-primary">{index + 1}</span>
            <div><p className="text-sm font-semibold">{item.title}</p><p className="mt-0.5 text-[13px] leading-relaxed text-muted-foreground">{item.text}</p></div>
          </li>)}
        </ol>
      </section>
      <section aria-label="Help and community" className="rounded-2xl border border-border bg-card p-5">
        <h3 className="text-base font-bold tracking-tight">Help and community</h3>
        <p className="mt-0.5 text-[13px] text-muted-foreground">Guides, news and people to ask.</p>
        <ul className="mt-3 space-y-1">
          {resources.map(({ label, text, href, icon: Icon }) => <li key={href}>
            <a href={href} target="_blank" rel="noopener noreferrer" className="group -mx-2 flex items-center gap-3 rounded-xl px-2 py-2 transition hover:bg-accent/60">
              <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-primary/10 text-primary"><Icon aria-hidden="true" className="size-4"/></span>
              <span className="min-w-0 flex-1"><span className="block text-sm font-semibold">{label}</span><span className="block text-xs text-muted-foreground">{text}</span></span>
              <ExternalLink aria-hidden="true" className="size-4 shrink-0 text-muted-foreground transition group-hover:text-primary"/><span className="sr-only">(opens in a new tab)</span>
            </a>
          </li>)}
        </ul>
      </section>
    </div>
    </>}
  </div>;
}
