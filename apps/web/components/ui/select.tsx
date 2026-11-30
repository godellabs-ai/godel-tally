"use client";

import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Check, ChevronDown, Search } from "lucide-react";
import { DropdownPopover } from "@/components/ui/dropdown-popover";
import { cn } from "@/lib/utils";

export interface SelectOption { value: string; label: string; count?: number; disabled?: boolean }

interface Common {
  /** The field's name: shown above the trigger, or used as its accessible name when `hideLabel` is set. */
  label: string;
  options: SelectOption[];
  /** Shown when no option matches the value. */
  placeholder?: string;
  /** The value that means "no filter", so the trigger only highlights when something else is chosen. */
  neutral?: string;
  /** Adds a search box once there are more options than this. */
  searchAbove?: number;
  /** Drops the label above the trigger; the label stays as the accessible name. */
  hideLabel?: boolean;
  /** A shorter trigger for toolbars and table footers. */
  compact?: boolean;
  /** The menu's minimum width in px (it is never narrower than the trigger). */
  menuWidth?: number;
  disabled?: boolean;
  className?: string;
}
type Props = Common & (
  | { multiple: true; value: string[]; onChange: (value: string[]) => void }
  | { multiple?: false; value: string; onChange: (value: string) => void }
);

/**
 * The app's one dropdown: a field-like trigger and a menu with check marks, counts and an optional search.
 * Single choice closes on pick; multiple choice stays open and can be cleared. Menus render in a portal,
 * so panels, tables and popovers never clip them, and open upward near the bottom of the screen.
 */
export function Select(props: Props) {
  const { label, options, placeholder = "Any", neutral = "", searchAbove = 7, hideLabel, compact, menuWidth, disabled, className } = props;
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  // Inside a modal dialog the menu has to mount in that dialog; found when the trigger is clicked.
  const [host, setHost] = useState<HTMLElement | null>(null);
  const trigger = useRef<HTMLButtonElement>(null), search = useRef<HTMLInputElement>(null);
  const id = useId();
  const chosen = props.multiple ? props.value : [props.value];
  const active = props.multiple ? props.value.length > 0 : props.value !== neutral;
  const searchable = options.length > searchAbove;
  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? options.filter(option => option.label.toLowerCase().includes(q)) : options;
  }, [options, query]);
  useEffect(() => { if (open && searchable) search.current?.focus(); }, [open, searchable]);
  const labelOf = (value: string) => options.find(option => option.value === value)?.label;
  const summary = props.multiple
    ? chosen.length ? chosen.length === 1 ? labelOf(chosen[0]) ?? chosen[0] : `${chosen.length} selected` : placeholder
    : labelOf(props.value) ?? (props.value || placeholder);
  const close = () => { setOpen(false); setQuery(""); };
  const pick = (value: string) => {
    if (props.multiple) props.onChange(props.value.includes(value) ? props.value.filter(item => item !== value) : [...props.value, value]);
    else { props.onChange(value); close(); trigger.current?.focus(); }
  };
  const move = (event: React.KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") { event.stopPropagation(); close(); trigger.current?.focus(); return; }
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    event.preventDefault();
    const items = [...event.currentTarget.querySelectorAll<HTMLElement>('[role="option"]:not(:disabled)')];
    const index = items.indexOf(document.activeElement as HTMLElement);
    items[(index + (event.key === "ArrowDown" ? 1 : -1) + items.length) % items.length]?.focus();
  };
  return <div className={cn(hideLabel ? "inline-grid" : "grid gap-1.5", className)}>
    {hideLabel ? null : <span id={`${id}-label`} className="text-xs font-semibold text-muted-foreground">{label}</span>}
    <button ref={trigger} type="button" disabled={disabled} aria-label={label} aria-haspopup="listbox" aria-expanded={open} aria-controls={open ? `${id}-menu` : undefined}
      onClick={() => { setHost(trigger.current?.closest<HTMLElement>('[role="dialog"]') ?? null); setOpen(value => !value); }}
      className={cn("flex w-full items-center justify-between gap-2 rounded-lg border border-border bg-card text-left transition-colors hover:border-muted-foreground/50 focus-visible:outline-2 focus-visible:outline-primary disabled:opacity-50",
        compact ? "h-8 px-2.5 text-[12.5px]" : "h-9 px-3 text-sm", open && "border-primary ring-2 ring-primary/20", active && "font-semibold text-primary")}>
      <span className="truncate">{summary}</span>
      <ChevronDown aria-hidden="true" className={cn("size-3.5 shrink-0 text-muted-foreground transition-transform", open && "rotate-180")}/>
    </button>
    {open ? <DropdownPopover triggerRef={trigger} container={host} onClose={close} minWidth={menuWidth} className="p-1.5">
      <div id={`${id}-menu`} role="listbox" aria-label={label} aria-multiselectable={props.multiple || undefined} onKeyDown={move} data-filter-menu>
        {searchable ? <label className="mb-1 flex h-8 items-center gap-1.5 rounded-md border border-border px-2 text-muted-foreground focus-within:border-primary">
          <Search aria-hidden="true" className="size-3.5"/>
          <input ref={search} value={query} onChange={event => setQuery(event.target.value)} aria-label={`Search ${label.toLowerCase()}`} placeholder="Search…" className="min-w-0 flex-1 bg-transparent text-[13px] text-foreground outline-none"/>
        </label> : null}
        <div className="max-h-60 overflow-y-auto">
          {shown.map(option => {
            const on = chosen.includes(option.value);
            return <button key={option.value} type="button" role="option" data-value={option.value} aria-selected={on} disabled={option.disabled} onClick={() => pick(option.value)}
              className={cn("flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-[13px] hover:bg-muted focus-visible:bg-muted focus-visible:outline-none disabled:opacity-40", on && "font-semibold text-primary")}>
              <span className="grid size-4 shrink-0 place-items-center">{on ? <Check aria-hidden="true" className="size-3.5"/> : null}</span>
              <span className="min-w-0 flex-1 truncate">{option.label}</span>
              {option.count !== undefined ? <span className="tabular-nums text-xs text-muted-foreground">{option.count.toLocaleString("en-US")}</span> : null}
            </button>;
          })}
          {!shown.length ? <p className="px-2 py-2 text-[13px] text-muted-foreground">No match</p> : null}
        </div>
        {props.multiple && chosen.length ? <button type="button" onClick={() => props.onChange([])} className="mt-1 w-full rounded-md border-t border-border px-2 pt-2 text-left text-xs font-semibold text-primary hover:underline">Clear selection</button> : null}
      </div>
    </DropdownPopover> : null}
  </div>;
}
