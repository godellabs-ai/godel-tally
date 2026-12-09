import { BookOpen, ExternalLink, MessagesSquare } from "lucide-react";

import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

const resources = [
  { label: "Getting started", href: "https://godel-labs.ai/docs/tally/installation", icon: BookOpen },
  { label: "Join the community", href: "https://discord.com/invite/HGXeCxJ532", icon: MessagesSquare },
] as const;

export function ResourceLinks({ collapsed = false, inline = false, onNavigate }: {
  collapsed?: boolean;
  inline?: boolean;
  onNavigate?: () => void;
}) {
  return (
    <nav aria-label="Help and community" className={cn("flex gap-1", inline ? "flex-wrap justify-center gap-x-4" : "flex-col")}>
      {resources.map(({ label, href, icon: Icon }) => {
        const link = (
          <a
            href={href}
            target="_blank"
            rel="noopener noreferrer"
            onClick={onNavigate}
            className={cn(
              "flex items-center text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary",
              inline ? "gap-1.5 rounded-lg py-2 text-xs font-medium" : "h-[34px] rounded-[9px] text-[13px] font-medium whitespace-nowrap " + (collapsed ? "justify-center px-0" : "gap-3 px-3")
            )}
          >
            <Icon aria-hidden="true" strokeWidth={inline ? 2 : 1.8} className={inline ? "size-4 shrink-0" : "size-[18px] shrink-0"} />
            {collapsed ? <span className="sr-only">{label}</span> : <span className="truncate">{label}</span>}
            <span className="sr-only"> (opens in a new tab)</span>
            {!collapsed && !inline && <ExternalLink aria-hidden="true" className="ml-auto size-3 shrink-0 opacity-60" />}
          </a>
        );

        return collapsed ? (
          <Tooltip key={href}>
            <TooltipTrigger asChild>{link}</TooltipTrigger>
            <TooltipContent side="right">{label}</TooltipContent>
          </Tooltip>
        ) : <div key={href}>{link}</div>;
      })}
    </nav>
  );
}
