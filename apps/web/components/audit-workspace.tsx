"use client";

import { ScrollText } from "lucide-react";
import { EmptyState } from "@/components/ui/empty-state";

import * as React from "react";
import {
  CheckCircle2,
  Copy,
  Search,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Pagination } from "@/components/ui/pagination";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Select } from "@/components/ui/select";
import { ExportButtons, type ExportRows } from "./export-buttons";
import { getTallyAudit, type AuditEvent } from "../lib/tally";
import { formatDateTime } from "../lib/datetime";
import { describeFilters, MAX_EXPORT_ROWS } from "../lib/export";

const ranges = [{ value: "all", label: "All retained events" }, { value: "168", label: "Last 7 days" }, { value: "720", label: "Last 30 days" }];
const rangeLabel = (value: string) => ranges.find(range => range.value === value)?.label ?? "All retained events";
const exportColumns = ["audit_id", "at", "actor", "action", "entity_type", "entity_id", "detail"];
/** The `?since=` part of an audit request for the chosen range, or nothing for all events. */
const sinceQuery = (range: string) => range === "all" ? [] : [`since=${encodeURIComponent(new Date(Date.now() - Number(range) * 3_600_000).toISOString())}`];
const matchesSearch = (event: AuditEvent, query: string) => !query || [event.action, event.actor, event.entity_type, event.entity_id, JSON.stringify(event.detail)].join(" ").toLowerCase().includes(query);

interface AuditWorkspaceProps {
  events: AuditEvent[];
  /** Cursor for the next (older) page when the server has more events. */
  nextCursor?: string;
}

export function AuditWorkspace({ events: firstPage, nextCursor: firstCursor }: AuditWorkspaceProps) {
  const [events, setEvents] = React.useState<AuditEvent[]>(firstPage);
  const [nextCursor, setNextCursor] = React.useState<string | undefined>(firstCursor);
  const [loadingMore, setLoadingMore] = React.useState(false);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [range, setRange] = React.useState("all");
  const [rangeLoading, setRangeLoading] = React.useState(false);

  async function changeRange(next: string) {
    setRange(next);
    setRangeLoading(true);
    setLoadError(null);
    try {
      const page = await getTallyAudit(undefined, next === "all" ? "" : `?${sinceQuery(next).join("&")}`);
      if (!page) throw new Error("no page");
      setEvents(page.items);
      setNextCursor(page.next_cursor);
      setCurrentPage(1);
    } catch {
      setLoadError("That time range could not be loaded. Try again.");
    } finally {
      setRangeLoading(false);
    }
  }

  /** Every event the range and search match, newest first, up to the export cap. */
  async function collectExport(): Promise<ExportRows> {
    const needle = query.trim().toLowerCase();
    const records: AuditEvent[] = [];
    let cursor: string | undefined;
    let more = true;
    while (more) {
      const page = await getTallyAudit(undefined, `?${[...sinceQuery(range), "limit=500", ...(cursor ? [`cursor=${encodeURIComponent(cursor)}`] : [])].join("&")}`);
      if (!page) throw new Error("The audit log could not be read. Try again.");
      records.push(...page.items.filter(event => matchesSearch(event, needle)));
      cursor = page.next_cursor;
      more = Boolean(cursor) && records.length < MAX_EXPORT_ROWS;
    }
    return { columns: exportColumns, records: records.slice(0, MAX_EXPORT_ROWS) as unknown as Record<string, unknown>[], total: cursor ? undefined : records.length };
  }

  async function loadOlder() {
    if (!nextCursor) return;
    setLoadingMore(true);
    setLoadError(null);
    try {
      const page = await getTallyAudit(undefined, `?${[...sinceQuery(range), `cursor=${encodeURIComponent(nextCursor)}`].join("&")}`);
      if (!page) throw new Error("no page");
      setEvents((current) => [...current, ...page.items]);
      setNextCursor(page.next_cursor);
    } catch {
      setLoadError("Older events could not be loaded. Try again.");
    } finally {
      setLoadingMore(false);
    }
  }

  const [query, setQuery] = React.useState("");
  const [currentPage, setCurrentPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(10);
  const [selectedEvent, setSelectedEvent] = React.useState<AuditEvent | null>(null);
  const [sheetOpen, setSheetOpen] = React.useState(false);
  const [copied, setCopied] = React.useState(false);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? events.filter((e) => matchesSearch(e, q)) : events;
  }, [events, query]);

  const totalPages = Math.ceil(filtered.length / pageSize);
  const paginated = React.useMemo(() => {
    const start = (currentPage - 1) * pageSize;
    return filtered.slice(start, start + pageSize);
  }, [filtered, currentPage, pageSize]);

  function handleRowClick(e: AuditEvent) {
    setSelectedEvent(e);
    setSheetOpen(true);
  }

  function copyJson() {
    if (!selectedEvent) return;
    navigator.clipboard.writeText(JSON.stringify(selectedEvent, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  return (
    <div className="space-y-6">

      <div className="flex items-center gap-3 rounded-xl border border-border bg-card p-3 shadow-xs">
        <label className="flex h-9 min-w-64 flex-1 items-center gap-2 rounded-lg border border-border bg-background px-3 text-xs text-muted-foreground focus-within:ring-1 focus-within:ring-ring">
          <Search className="size-4 shrink-0 text-muted-foreground" />
          <input
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setCurrentPage(1);
            }}
            placeholder="Search action, actor, entity ID, audit receipt..."
            className="w-full bg-transparent outline-none text-foreground"
          />
        </label>
        <div className="w-48 shrink-0">
          <Select label="Time range" hideLabel compact neutral="all" options={ranges} value={range} onChange={(value) => void changeRange(value)} />
        </div>
        <ExportButtons dataset="audit" disabled={rangeLoading} filters={describeFilters([range !== "all" && rangeLabel(range), query.trim() && `search "${query.trim().slice(0, 80)}"`])} collect={collectExport} />
      </div>

      {/* Audit Table */}
      <div className="rounded-xl border border-border bg-card shadow-xs overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead className="w-[30%]">Event</TableHead>
              <TableHead className="w-[18%]">Target</TableHead>
              <TableHead className="w-[18%]">Actor</TableHead>
              <TableHead>Details</TableHead>
              <TableHead className="w-[140px] whitespace-nowrap">When</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paginated.map((event) => {
              const tag = categoryOf(event.action);
              const chips = detailChips(event.detail);
              return (
              <TableRow
                key={event.audit_id}
                onClick={() => handleRowClick(event)}
                className="group cursor-pointer transition-colors"
              >
                <TableCell>
                  <div className="flex min-w-0 flex-col items-start gap-1">
                    <span className={`inline-flex h-5 items-center rounded-full border px-2 text-[10px] font-semibold uppercase tracking-wide ${tag.tone}`}>{tag.label}</span>
                    <span className="max-w-full truncate text-[13px] font-semibold text-foreground transition-colors group-hover:text-primary">{actionTitle(event.action)}</span>
                  </div>
                </TableCell>

                <TableCell>
                  <span className="inline-flex h-5 items-center rounded-md bg-muted px-1.5 text-[11px] font-medium text-muted-foreground">{event.entity_type.replaceAll("_", " ")}</span>
                  <p title={event.entity_id} className="mt-1 max-w-[160px] truncate font-mono text-[11px] text-muted-foreground">{event.entity_id}</p>
                </TableCell>

                <TableCell>
                  <span className="flex min-w-0 items-center gap-2">
                    <span aria-hidden="true" className="grid size-6 shrink-0 place-items-center rounded-full bg-primary/10 text-[10px] font-bold uppercase text-primary">{event.actor.slice(0, 1)}</span>
                    <span title={event.actor} className="max-w-[150px] truncate text-xs text-foreground">{event.actor}</span>
                  </span>
                </TableCell>

                <TableCell>
                  {chips.length ? <span className="flex flex-wrap gap-1">{chips.map(chip => <span key={chip.key} title={`${chip.key}: ${chip.value}`} className="inline-flex max-w-[200px] items-center gap-1 truncate rounded-md border border-border bg-muted/40 px-1.5 py-0.5 text-[11px]"><span className="text-muted-foreground">{chip.key}</span><span className="truncate font-medium text-foreground">{chip.value}</span></span>)}</span>
                    : <span className="text-xs text-muted-foreground">No details</span>}
                </TableCell>

                <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                  {event.at ? formatDateTime(event.at) : "N/A"}
                </TableCell>
              </TableRow>
              );
            })}

            {paginated.length === 0 && (
              <TableRow>
                <TableCell
                  colSpan={5}
                  className="p-0"
                >
                  <EmptyState variant="inline" icon={ScrollText} title="No audit events yet" description="Administrative and operational changes will appear here as they happen." />
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>

        {/* Pagination Footer */}
        <Pagination
          currentPage={currentPage}
          totalPages={totalPages}
          totalItems={filtered.length}
          pageSize={pageSize}
          onPageChange={setCurrentPage}
          onPageSizeChange={(size) => {
            setPageSize(size);
            setCurrentPage(1);
          }}
        />
      </div>

      {nextCursor && (
        <div className="flex items-center justify-center gap-3">
          <Button variant="outline" size="sm" onClick={loadOlder} disabled={loadingMore}>
            {loadingMore ? "Loading..." : "Load older events"}
          </Button>
          {loadError && <span role="alert" className="text-xs text-destructive">{loadError}</span>}
        </div>
      )}

      {/* Slide-over Inspection Sheet */}
      <Sheet open={sheetOpen} onOpenChange={setSheetOpen}>
        <SheetContent side="right" className="space-y-6">
          <SheetHeader>
            <div className="flex items-center gap-2 mb-1">
              <Badge variant="outline" className="font-mono text-[10px]">
                Audit Receipt
              </Badge>
            </div>
            <SheetTitle className="text-lg font-bold tracking-tight text-foreground">
              {selectedEvent ? label(selectedEvent.action) : "Audit Event"}
            </SheetTitle>
            <SheetDescription className="font-mono text-[11px] text-muted-foreground">
              {selectedEvent ? formatDateTime(selectedEvent.at) : ""}
            </SheetDescription>
          </SheetHeader>

          {selectedEvent && (
            <div className="space-y-4">
              <div className="rounded-xl border border-border bg-card divide-y divide-border/50 text-xs">
                <div className="flex items-center justify-between p-3">
                  <span className="text-muted-foreground">Audit ID</span>
                  <span className="font-mono text-[10px] text-foreground">{selectedEvent.audit_id}</span>
                </div>
                <div className="flex items-center justify-between p-3">
                  <span className="text-muted-foreground">Actor</span>
                  <span className="font-mono font-semibold">{selectedEvent.actor}</span>
                </div>
                <div className="flex items-center justify-between p-3">
                  <span className="text-muted-foreground">Target Entity</span>
                  <span className="font-semibold">{selectedEvent.entity_type} : {selectedEvent.entity_id}</span>
                </div>
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                    Structured Detail Payload
                  </span>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={copyJson}
                    className="h-7 text-[11px] gap-1"
                  >
                    {copied ? <CheckCircle2 className="size-3 text-emerald-500" /> : <Copy className="size-3" />}
                    {copied ? "Copied" : "Copy JSON"}
                  </Button>
                </div>
                <pre className="custom-scrollbar max-h-64 overflow-auto rounded-xl border border-border bg-muted/40 p-3 font-mono text-[11px] text-foreground leading-relaxed">
                  {JSON.stringify(selectedEvent.detail, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}

const categoryTones: Record<string, string> = {
  auth: "border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300",
  registry: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  connector: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  connectors: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  data: "border-destructive/30 bg-destructive/10 text-destructive",
  authorization: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
};
/** The first part of an action name ("auth" in "auth.user.role_changed") is its category. */
function categoryOf(action: string) {
  const first = action.split(/[._]/)[0] || "event";
  return { label: first, tone: categoryTones[first] ?? "border-border bg-muted text-muted-foreground" };
}
/** The rest of the action name, read as a phrase: "User role changed". */
function actionTitle(action: string) {
  const parts = action.split(/[._]/).filter(Boolean);
  const rest = (parts.length > 1 ? parts.slice(1) : parts).join(" ");
  return rest.charAt(0).toUpperCase() + rest.slice(1);
}
/** Up to two short key and value pairs from an event's detail. */
function detailChips(detail: Record<string, unknown> | null | undefined) {
  if (!detail) return [];
  return Object.entries(detail).slice(0, 2).map(([key, value]) => ({ key: label(key), value: typeof value === "object" && value !== null ? JSON.stringify(value) : String(value) }));
}

function label(value: string) {
  return value.replaceAll(/[._]/g, " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}
