"use client";

import { Cable, LayoutDashboard, Library, LogOut, Menu, Rocket, ScrollText, Settings, Users, X, Zap } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";

import { Brand } from "@/components/brand";
import { ResourceLinks } from "@/components/resource-links";
import { ThemeToggle } from "@/components/theme-toggle";
import { isAuthPage, useCurrentUser } from "@/lib/current-user";

const routes = [
  ["/start", "Start", "Set up Tally, learn how it works and find your way around.", Rocket],
  ["/", "Overview", "AI findings, authorization decisions and connections across your estate.", LayoutDashboard],
  ["/connectors", "Connectors", "Add and manage discovery sources.", Cable],
  ["/registry", "AI Registry", "Manage provider, model and MCP sanctions.", Library],
  ["/upgrade", "Upgrade", "Upgrade this Tally installation to Gödel Gate.", Zap],
  ["/audit", "Audit logs", "Administrative and operational changes.", ScrollText],
  ["/settings", "Settings", "Directory provisioning, email delivery and data management.", Settings],
  ["/users", "Users", "Manage Tally console access.", Users],
] as const;
const adminRoutes = new Set<string>(["/audit", "/settings", "/users"]);

export function Topbar() {
  const pathname = usePathname();
  const router = useRouter();
  const [menuOpen, setMenuOpen] = useState(false);
  const user = useCurrentUser();
  const admin = user?.role === "admin";
  const menu = routes.filter(([href]) => admin || !adminRoutes.has(href));
  const route = routes.find(([prefix]) => prefix === "/" ? pathname === "/" : pathname.startsWith(prefix)) ?? routes[0];
  const [, title, subtitle, Icon] = route;
  async function signOut() { await fetch("/api/v1/auth/logout", { method: "POST" }); router.replace("/signin"); router.refresh(); }
  if (isAuthPage(pathname)) return null;

  return (
    <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-4 bg-background px-6 transition-colors duration-300">
      <div className="flex min-w-0 items-center gap-3.5">
        <button type="button" aria-label={menuOpen ? "Close navigation" : "Open navigation"} onClick={() => setMenuOpen((open) => !open)} className="grid size-9 place-items-center rounded-lg border border-border md:hidden">{menuOpen ? <X className="size-4" /> : <Menu className="size-4" />}</button>
        <div className="md:hidden"><Brand /></div>
        <span className="hidden size-8 shrink-0 place-items-center rounded-md bg-primary/10 text-primary md:grid"><Icon className="size-4" /></span>
        <div className="min-w-0"><h1 className="truncate text-xl font-bold leading-tight tracking-tight md:text-2xl">{title}</h1><p className="mt-0.5 truncate text-[13px] leading-tight text-muted-foreground">{subtitle}</p></div>
      </div>
      <div className="flex shrink-0 items-center gap-2.5">
        {/* Pages put their own status here (the Overview's latest evidence and refresh). */}
        <div id="topbar-slot" className="flex items-center" />
        <ThemeToggle />
        {user ? <span aria-hidden="true" className="mx-0.5 h-5 w-px bg-border" /> : null}
        {user ? <UserMenu name={user.display_name || user.email} email={user.email} role={user.role} onSignOut={signOut} /> : null}
      </div>
      {menuOpen ? <div className="fixed inset-x-0 top-14 max-h-[calc(100dvh-3.5rem)] overflow-y-auto border-b border-border bg-card p-3 shadow-xl md:hidden">
        <nav aria-label="Mobile navigation" className="grid gap-1">{menu.map(([href, label, , NavIcon]) => <Link key={href} href={href} onClick={() => setMenuOpen(false)} className={`flex items-center gap-2.5 rounded-lg px-3 py-2.5 text-sm font-bold ${isActive(pathname, href) ? "bg-primary/10 text-foreground" : "text-muted-foreground hover:bg-accent"}`}><NavIcon className={`size-4 ${isActive(pathname, href) ? "text-primary" : ""}`} />{label}</Link>)}</nav>
        <div className="mt-3 border-t border-border/30 pt-2"><ResourceLinks onNavigate={() => setMenuOpen(false)} /></div>
      </div> : null}
    </header>
  );
}
function isActive(pathname: string, href: string) { return href === "/" ? pathname === "/" : pathname === href || pathname.startsWith(`${href}/`); }

function UserMenu({ name, email, role, onSignOut }: { name: string; email: string; role: string; onSignOut: () => void | Promise<void> }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const initials = name.split(/[\s@._-]+/).filter(Boolean).slice(0, 2).map(part => part[0]!.toUpperCase()).join("") || "?";
  const roleLabel = role === "admin" ? "Admin" : "Member";
  useEffect(() => {
    if (!open) return;
    const away = (event: PointerEvent) => { if (!box.current?.contains(event.target as Node)) setOpen(false); };
    const escape = (event: KeyboardEvent) => { if (event.key === "Escape") setOpen(false); };
    document.addEventListener("pointerdown", away); document.addEventListener("keydown", escape);
    return () => { document.removeEventListener("pointerdown", away); document.removeEventListener("keydown", escape); };
  }, [open]);
  return <div ref={box} className="relative">
    <button type="button" aria-haspopup="menu" aria-expanded={open} aria-label={`Account menu for ${name}`} title={name} onClick={() => setOpen(current => !current)}
      className="grid size-9 place-items-center rounded-full bg-primary/10 text-xs font-bold text-primary transition hover:bg-primary/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background">
      {initials}
    </button>
    {open ? <div role="menu" className="absolute right-0 top-11 z-40 w-64 overflow-hidden rounded-xl border border-border bg-card shadow-xl">
      <div className="flex items-center gap-3 p-3.5">
        <span aria-hidden="true" className="grid size-10 shrink-0 place-items-center rounded-full bg-primary text-sm font-bold text-primary-foreground">{initials}</span>
        <div className="min-w-0"><p className="truncate text-sm font-semibold">{name}</p><p className="truncate text-xs text-muted-foreground">{email}</p>
          <span className="mt-1 inline-block rounded-full bg-primary/10 px-2 py-0.5 text-[10.5px] font-semibold text-primary">{roleLabel}</span></div>
      </div>
      <div className="border-t border-border p-1.5">
        <button type="button" role="menuitem" onClick={() => void onSignOut()} className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium text-destructive transition-colors hover:bg-destructive/10"><LogOut aria-hidden="true" className="size-4" />Sign out</button>
      </div>
    </div> : null}
  </div>;
}
