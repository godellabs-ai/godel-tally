"use client";

import {
  Bot,
  Cable,
  ClipboardClock,
  LayoutDashboard,
  PanelLeft,
  Rocket,
  Settings,
  ArrowUpCircle,
  Users,
} from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";

import { Brand } from "@/components/brand";
import { ResourceLinks } from "@/components/resource-links";
import { isAuthPage, useCurrentUser } from "@/lib/current-user";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

const primaryItems = [
  ["Start", "/start", Rocket],
  ["Overview", "/", LayoutDashboard],
  ["Connectors", "/connectors", Cable],
  ["AI Registry", "/registry", Bot],
  ["Upgrade", "/upgrade", ArrowUpCircle],
] as const;

const adminItems = [
  ["Users", "/users", Users],
  ["Audit logs", "/audit", ClipboardClock],
  ["Settings", "/settings", Settings],
] as const;

export function Sidebar() {
  const pathname = usePathname();
  const [collapsed, setCollapsed] = useState(false);
  // Administration is hidden from members; Tally also refuses these APIs for them.
  const user = useCurrentUser();
  const admin = user?.role === "admin";

  useEffect(() => {
    const frame = window.requestAnimationFrame(() => {
      setCollapsed(localStorage.getItem("godel_tally_sidebar_collapsed") === "true");
    });
    return () => window.cancelAnimationFrame(frame);
  }, []);

  function toggleCollapsed() {
    setCollapsed((current) => {
      const next = !current;
      localStorage.setItem("godel_tally_sidebar_collapsed", String(next));
      return next;
    });
  }

  if (isAuthPage(pathname)) return null;

  return (
    <TooltipProvider delayDuration={0}>
      <aside
        className={cn(
          "group hidden h-dvh shrink-0 flex-col overflow-hidden border-r border-border bg-card transition-[width] duration-200 relative md:flex",
          collapsed ? "w-[68px]" : "w-[232px]"
        )}
      >
      {/* Sidebar Header with Brand & Primary Collapse Button */}
      <div
        className={cn(
          "flex h-16 shrink-0 items-center",
          collapsed ? "justify-center px-0" : "justify-between gap-2 pl-5 pr-3.5"
        )}
      >
        {collapsed ? (
          <div className="relative flex size-8 items-center justify-center">
            <Link
              href="/"
              className="flex size-8 items-center justify-center transition-opacity hover:opacity-80 group-hover:hidden"
            >
              <Brand collapsed={true} />
            </Link>

            <button
              type="button"
              onClick={toggleCollapsed}
              aria-label="Expand sidebar"
              className="hidden size-[34px] items-center justify-center rounded-[9px] bg-primary text-primary-foreground transition-[filter] hover:brightness-110 cursor-pointer group-hover:flex"
            >
              <PanelLeft className="size-4" />
            </button>
          </div>
        ) : (
          <>
            <Link
              href="/"
              className="inline-flex items-center transition-opacity hover:opacity-80"
            >
              <Brand collapsed={false} className="[&_img]:h-7" />
            </Link>

            <button
              type="button"
              onClick={toggleCollapsed}
              aria-label="Collapse sidebar"
              className="flex size-[34px] items-center justify-center rounded-[9px] bg-primary text-primary-foreground transition-[filter] hover:brightness-110 cursor-pointer"
            >
              <PanelLeft className="size-4" />
            </button>
          </>
        )}
      </div>

      <nav className="flex flex-1 flex-col gap-0.5 overflow-y-auto px-2.5 py-1.5" aria-label="Primary navigation">
        {primaryItems.filter(([, href]) => admin || href !== "/upgrade").map(([label, href, Icon]) => (
          <NavItem
            key={href}
            label={label}
            href={href}
            icon={Icon}
            active={isActive(pathname, href)}
            collapsed={collapsed}
          />
        ))}

        {admin && (!collapsed ? (
          <div className="mx-3 mb-1.5 mt-4 text-[10.5px] font-semibold uppercase tracking-[0.1em] text-muted-foreground">
            Admin
          </div>
        ) : (
          <div className="mx-auto my-2 h-px w-8 bg-border" />
        ))}

        {admin && adminItems.map(([label, href, Icon]) => (
          <NavItem
            key={href}
            label={label}
            href={href}
            icon={Icon}
            active={isActive(pathname, href)}
            collapsed={collapsed}
          />
        ))}
      </nav>
      <div className="shrink-0 border-t border-border">
        {user ? <UserBlock name={user.display_name || user.email} role={user.role} collapsed={collapsed} /> : null}
        <div className="px-3 pb-3 pt-1"><ResourceLinks collapsed={collapsed} /></div>
      </div>
    </aside>
  </TooltipProvider>
  );
}

function NavItem({
  label,
  href,
  icon: Icon,
  active,
  collapsed,
}: {
  label: string;
  href: string;
  icon: typeof LayoutDashboard;
  active: boolean;
  collapsed: boolean;
}) {
  const link = (
    <Link
      href={href}
      aria-current={active ? "page" : undefined}
      className={cn(
        "group flex h-[38px] w-full items-center rounded-[9px] text-[13.5px] font-medium transition-colors",
        collapsed ? "justify-center px-0" : "gap-3 px-3",
        active
          ? "bg-primary/[0.14] font-semibold text-[#5b41cf] dark:text-[oklch(76%_0.17_284)]"
          : "text-muted-foreground hover:bg-muted hover:text-foreground"
      )}
    >
      <Icon
        className="size-[18px] shrink-0"
        strokeWidth={1.8}
      />
      {!collapsed && <span>{label}</span>}
    </Link>
  );

  if (collapsed) {
    return (
      <Tooltip>
        <TooltipTrigger asChild>{link}</TooltipTrigger>
        <TooltipContent side="right" className="font-medium">
          {label}
        </TooltipContent>
      </Tooltip>
    );
  }

  return link;
}

function UserBlock({ name, role, collapsed }: { name: string; role: string; collapsed: boolean }) {
  const initials = name.split(/[\s@._-]+/).filter(Boolean).slice(0, 2).map(part => part[0]!.toUpperCase()).join("") || "?";
  const avatar = <span aria-hidden="true" className="grid size-8 shrink-0 place-items-center rounded-full bg-muted text-xs font-semibold">{initials}</span>;
  if (collapsed) {
    return (
      <Tooltip>
        <TooltipTrigger asChild><div className="flex justify-center py-3" aria-label={`${name}, ${role}`}>{avatar}</div></TooltipTrigger>
        <TooltipContent side="right" className="font-medium">{name} · {role === "admin" ? "Admin" : "Member"}</TooltipContent>
      </Tooltip>
    );
  }
  return (
    <div className="flex items-center gap-2.5 px-4 py-3">
      {avatar}
      <span className="flex min-w-0 flex-col text-[13px] font-semibold leading-tight">
        <span className="truncate">{name}</span>
        <small className="text-[11px] font-normal text-muted-foreground">{role === "admin" ? "Admin" : "Member"}</small>
      </span>
    </div>
  );
}

function isActive(pathname: string, href: string) {
  return href === "/" ? pathname === "/" : pathname === href || pathname.startsWith(`${href}/`);
}
