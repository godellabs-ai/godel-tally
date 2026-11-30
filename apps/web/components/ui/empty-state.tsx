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

  return (
    <div
      role="status"
      className={cn(
        "flex w-full animate-fade-in flex-col items-center justify-center text-center",
        variant === "page" && "card-surface min-h-[calc(100vh-8.5rem)] p-12",
        variant === "card" && "mx-auto my-6 max-w-2xl rounded-2xl border border-dashed border-border bg-muted/20 p-12",
        variant === "inline" && "px-6 py-14",
        className,
      )}
    >
      <div className="relative mb-5">
        <span aria-hidden="true" className="absolute inset-0 -m-2.5 rounded-3xl bg-primary/5 ring-1 ring-primary/10" />
        <span className="relative grid size-14 place-items-center rounded-2xl border border-primary/15 bg-card text-primary shadow-sm">
          <Icon className="size-7" />
        </span>
      </div>
      <h3 className="text-base font-semibold tracking-tight text-foreground">{title}</h3>
      <div className="mt-1.5 max-w-md text-[13px] leading-relaxed text-muted-foreground">{description}</div>
      {action ? <div className="mt-5 flex flex-wrap items-center justify-center gap-2">{action}</div> : null}
    </div>
  );
}
