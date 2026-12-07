/** Turning a table the user is looking at into a file they can download (FEAT-01). */

export type ExportFormat = "csv" | "json";
export type ExportDataset = "events" | "registry" | "audit" | "inventory";

/** Most rows one export will hold. A larger table is cut at the newest rows and the page says so. */
export const MAX_EXPORT_ROWS = 10_000;

/** A spreadsheet runs text that starts with one of these as a formula, so such text gets a leading quote. */
const formulaStart = /^[=+\-@\t\r]/;

export function csvCell(value: unknown): string {
  if (value === null || value === undefined) return "";
  let text = typeof value === "string" ? value : typeof value === "object" ? JSON.stringify(value) : String(value);
  if (typeof value === "string" && formulaStart.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

/** One record per row, in `columns` order. A byte-order mark first, so Excel reads it as UTF-8. */
export function toCsv(columns: string[], records: Record<string, unknown>[]): string {
  const lines = [columns.map(csvCell).join(","), ...records.map(record => columns.map(column => csvCell(record[column])).join(","))];
  return `﻿${lines.join("\r\n")}\r\n`;
}

export function buildExport(format: ExportFormat, columns: string[], records: Record<string, unknown>[]) {
  return format === "csv"
    ? { mime: "text/csv;charset=utf-8", text: toCsv(columns, records) }
    : { mime: "application/json", text: `${JSON.stringify(records, null, 2)}\n` };
}

/** `tally-events-2026-12-03T10-15-00Z.csv`: sorts by time and has no characters Windows rejects. */
export function exportFileName(dataset: ExportDataset, format: ExportFormat, now = new Date()) {
  return `tally-${dataset}-${now.toISOString().slice(0, 19).replaceAll(":", "-")}Z.${format}`;
}

/** Plain text for the audit entry, for example `Last 7 days · search "okta"`. */
export function describeFilters(parts: (string | false | null | undefined)[]) {
  const used = parts.filter((part): part is string => Boolean(part));
  return used.length ? used.join(" · ") : "No filters";
}
