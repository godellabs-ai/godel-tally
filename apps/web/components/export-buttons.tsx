"use client";

import { useEffect, useRef, useState } from "react";
import { Download, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useCurrentUser } from "../lib/current-user";
import { buildExport, exportFileName, MAX_EXPORT_ROWS, type ExportDataset, type ExportFormat } from "../lib/export";
import { tallyFetch } from "../lib/tally";

export interface ExportRows {
  columns: string[];
  records: Record<string, unknown>[];
  /** Rows the screen's filters match in all; more than `records` when the export was cut at the cap. */
  total?: number;
}

type Notice = { tone: "error" | "info"; text: string };

/** Gathers the rows, records the download in the audit log, then saves the file. Shared by both export controls. */
function useExport(dataset: ExportDataset, filters: string, collect: () => Promise<ExportRows>) {
  const user = useCurrentUser();
  const [busy, setBusy] = useState<ExportFormat | null>(null);
  const [message, setMessage] = useState<Notice | null>(null);

  async function run(format: ExportFormat) {
    setBusy(format); setMessage(null);
    try {
      const { columns, records, total } = await collect();
      if (!records.length) { setMessage({ tone: "info", text: "Nothing to export for these filters." }); return; }
      const recorded = await tallyFetch("/audit/exports", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ dataset, format, rows: records.length, filters }) });
      if (!recorded.ok) throw new Error(recorded.status === 403 ? "Only administrators can export." : "The export could not be recorded in the audit log, so nothing was downloaded. Try again.");
      const { mime, text } = buildExport(format, columns, records);
      const link = document.createElement("a");
      const url = URL.createObjectURL(new Blob([text], { type: mime }));
      link.href = url; link.download = exportFileName(dataset, format); link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
      setMessage(total && total > records.length
        ? { tone: "info", text: `Downloaded the newest ${records.length.toLocaleString()} of ${total.toLocaleString()} rows. Narrow the time range or filters to get the rest.` }
        : { tone: "info", text: `Downloaded ${records.length.toLocaleString()} ${records.length === 1 ? "row" : "rows"}.` });
    } catch (cause) {
      setMessage({ tone: "error", text: cause instanceof Error ? cause.message : "The export failed. Try again." });
    } finally { setBusy(null); }
  }
  return { admin: user?.role === "admin", busy, message, setMessage, run };
}

/**
 * Download what the page is showing as CSV or JSON. Only administrators see it. Each download
 * is recorded in the audit log first; if that fails nothing is downloaded.
 */
export function ExportButtons({ dataset, filters, collect, disabled = false }: {
  dataset: ExportDataset;
  /** The filters on screen, as text for the audit entry. */
  filters: string;
  /** Gathers every row the filters match, not just the page on screen. */
  collect: () => Promise<ExportRows>;
  disabled?: boolean;
}) {
  const { admin, busy, message, run } = useExport(dataset, filters, collect);
  if (!admin) return null;
  return <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Export">
    {(["csv", "json"] as const).map(format => <Button key={format} type="button" variant="outline" size="sm" disabled={disabled || busy !== null} onClick={() => void run(format)} className="h-8 gap-1.5 text-xs" title={`Download the rows that match the filters on screen as ${format.toUpperCase()} (up to ${MAX_EXPORT_ROWS.toLocaleString()})`}>
      {busy === format ? <Loader2 aria-hidden="true" className="size-3.5 animate-spin" /> : <Download aria-hidden="true" className="size-3.5" />}Export {format.toUpperCase()}
    </Button>)}
    {message ? <span role={message.tone === "error" ? "alert" : "status"} className={`text-xs ${message.tone === "error" ? "text-destructive" : "text-muted-foreground"}`}>{message.text}</span> : null}
  </div>;
}

export interface ExportRange { value: string; label: string; /** Days back from now, to show the start date. Leave out for "all" or a fixed range. */ days?: number; /** Said under the buttons instead of a start date. */ detail?: string }

/**
 * A small icon that opens a panel: pick how far back to go (when the data has a time range),
 * then download CSV or JSON. Takes no room in a crowded toolbar or over a canvas.
 */
export function ExportMenu({ dataset, title, filters, collect, ranges, defaultRange, note, disabled = false, className = "", align = "left" }: {
  dataset: ExportDataset;
  /** Heading of the panel, for example "Export AI inventory". */
  title: string;
  /** The filters in effect for the chosen range, as text for the panel and the audit entry. */
  filters: (range?: string) => string;
  collect: (range?: string) => Promise<ExportRows>;
  /** Time ranges to choose from. Leave out when the data has no date to go back from. */
  ranges?: ExportRange[];
  /** The range on screen now; the panel starts there. */
  defaultRange?: string;
  /** One line of plain-language detail under the buttons. */
  note?: string;
  disabled?: boolean;
  className?: string;
  /** Which edge of the icon the panel lines up with; "right" for an icon at the right edge of a canvas. */
  align?: "left" | "right";
}) {
  const [open, setOpen] = useState(false);
  const [picked, setPicked] = useState<string | null>(null);
  const [openedAt, setOpenedAt] = useState(0);
  const range = ranges?.length ? (ranges.find(option => option.value === (picked ?? defaultRange)) ?? ranges[0]).value : undefined;
  const chosen = ranges?.find(option => option.value === range);
  const description = filters(range);
  const { admin, busy, message, setMessage, run } = useExport(dataset, description, () => collect(range));
  const panel = useRef<HTMLDivElement>(null), trigger = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    const outside = (event: MouseEvent) => { const target = event.target as Node; if (!panel.current?.contains(target) && !trigger.current?.contains(target)) setOpen(false); };
    const escape = (event: KeyboardEvent) => { if (event.key === "Escape") { setOpen(false); trigger.current?.focus(); } };
    // Capture phase: the map canvas stops pointer events from bubbling, so a bubbling listener never hears a click on it.
    document.addEventListener("pointerdown", outside, true); document.addEventListener("keydown", escape);
    return () => { document.removeEventListener("pointerdown", outside, true); document.removeEventListener("keydown", escape); };
  }, [open]);
  if (!admin) return null;
  const from = chosen?.days && openedAt ? new Date(openedAt - chosen.days * 86_400_000).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : null;

  return <div className={`relative ${className}`}>
    <button ref={trigger} type="button" aria-haspopup="dialog" aria-expanded={open} aria-label="Export" title="Export as CSV or JSON" onClick={() => { setOpen(value => !value); setOpenedAt(Date.now()); setMessage(null); }}
      className={`grid size-8 place-items-center rounded-lg border border-border bg-card text-muted-foreground shadow-xs hover:text-foreground focus-visible:outline-2 focus-visible:outline-primary ${open ? "text-foreground" : ""}`}>
      <Download aria-hidden="true" className="size-4" />
    </button>
    {open ? <div ref={panel} role="dialog" aria-label={title} className={`absolute top-10 z-30 w-72 ${align === "right" ? "right-0" : "left-0"} space-y-3 rounded-lg border border-border bg-card p-3 text-xs shadow-lg`}>
      <p className="text-sm font-semibold text-foreground">{title}</p>
      {ranges?.length ? <div className="space-y-1.5">
        <p className="font-medium text-muted-foreground">Time range</p>
        <div role="group" aria-label="Time range" style={{ gridTemplateColumns: `repeat(${ranges.length}, minmax(0, 1fr))` }} className="grid gap-1 rounded-md bg-muted/60 p-0.5">
          {ranges.map(option => <button key={option.value} type="button" aria-pressed={option.value === range} onClick={() => { setPicked(option.value); setMessage(null); }}
            className={`h-7 rounded text-xs font-semibold ${option.value === range ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-foreground"}`}>{option.label}</button>)}
        </div>
        {from ? <p className="text-muted-foreground">From <span className="font-medium text-foreground">{from}</span> to now</p> : chosen?.detail ? <p className="text-muted-foreground">{chosen.detail}</p> : null}
      </div> : null}
      <p className="text-muted-foreground"><span className="font-medium text-foreground">Filters:</span> {description}</p>
      <div className="grid grid-cols-2 gap-2">
        {(["csv", "json"] as const).map(format => <Button key={format} type="button" size="sm" variant={format === "csv" ? "default" : "outline"} disabled={disabled || busy !== null} onClick={() => void run(format)} className="h-8 gap-1.5 text-xs">
          {busy === format ? <Loader2 aria-hidden="true" className="size-3.5 animate-spin" /> : <Download aria-hidden="true" className="size-3.5" />}{format.toUpperCase()}
        </Button>)}
      </div>
      {message ? <p role={message.tone === "error" ? "alert" : "status"} className={message.tone === "error" ? "text-destructive" : "text-foreground"}>{message.text}</p> : null}
      <p className="border-t border-border pt-2 text-[11px] leading-snug text-muted-foreground">{note ? `${note} ` : ""}Up to {MAX_EXPORT_ROWS.toLocaleString()} rows. Each download is recorded in the audit log.</p>
    </div> : null}
  </div>;
}
