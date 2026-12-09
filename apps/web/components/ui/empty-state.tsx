"use client";

import React from "react";
import { LucideIcon, Inbox } from "lucide-react";
import { cn } from "@/lib/utils";

export interface EmptyStateProps {
  icon?: LucideIcon | React.ComponentType<{ className?: string }>;
  title: string;
  description: React.ReactNode;
  variant?: "card" | "page" | "inline";
  action?: React.ReactNode;
  className?: string;
}

/** A calm, centered "nothing here yet" panel with an icon, a reason and an optional next step. */
export function EmptyState({ icon, title, description, variant = "card", action, className }: EmptyStateProps) {
  const Icon = icon ?? Inbox;

  // One size on every page: only the frame around it differs.
  return (
    <div
      role="status"
      className={cn(
        "flex w-full animate-fade-in flex-col items-center justify-center text-center",
        variant === "page" && "card-surface min-h-[calc(100vh-8.5rem)] px-6 py-10",
        variant === "card" && "mx-auto my-4 max-w-xl rounded-xl border border-dashed border-border bg-muted/20 px-6 py-10",
        variant === "inline" && "px-6 py-10",
        className,
      )}
    >
      <span className="mb-3 grid size-10 place-items-center rounded-xl border border-border bg-card text-muted-foreground shadow-xs">
        <Icon className="size-5" />
      </span>
      <h3 className="text-sm font-semibold tracking-tight text-foreground">{title}</h3>
      <div className="mt-1 max-w-sm text-xs leading-relaxed text-muted-foreground">{description}</div>
      {action ? <div className="mt-4 flex flex-wrap items-center justify-center gap-2">{action}</div> : null}
    </div>
  );
}
