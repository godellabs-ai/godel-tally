"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw, SlidersHorizontal } from "lucide-react";

import { RegistrySelectionActions, SANCTION_OPTIONS, SanctionSwitch } from "./registry-controls";
import { Button } from "./ui/button";
import { CustomTable, type Column } from "./ui/custom-table";
import { SearchableDropdown } from "./ui/searchable-dropdown";
import { useCurrentUser } from "../lib/current-user";
import { tallyFetch } from "../lib/tally";
import { formatDate, formatDateTime } from "../lib/datetime";
import { mcpEvidenceLabel, saveMcpDecision, type McpRegistry, type McpServer, type McpTool } from "../lib/mcp";

type Row = { id: string; server: McpServer; tool?: McpTool };
const INVENTORY_OPTIONS = [
  { value: "servers", label: "MCP servers" },
  { value: "tools", label: "Reported tools" },
];

export function McpRegistryWorkspace({ canWrite = true }: { canWrite?: boolean }) {
  const user = useCurrentUser();
  const writable = canWrite && user?.role === "admin";
  const [data, setData] = useState<McpRegistry | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(""), 5000);
    return () => window.clearTimeout(timer);
  }, [notice]);
  const [query, setQuery] = useState("");
  const [view, setView] = useState("servers");
  const [status, setStatus] = useState("all");
  const [observed, setObserved] = useState(false);
  const [selected, setSelected] = useState<Set<string | number>>(new Set());
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [sortKey, setSortKey] = useState("name");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("asc");

  const load = useCallback(async (signal?: AbortSignal) => {
    setError("");
    try {
      const response = await tallyFetch("/registry/mcp", { cache: "no-store", signal });
      if (!response.ok) throw new Error("MCP registry is unavailable.");
      const next = await response.json() as McpRegistry;
      if (!signal?.aborted) setData(next);
    } catch (error) {
      if (!signal?.aborted) setError(error instanceof Error ? error.message : "MCP registry is unavailable.");
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    const timer = window.setTimeout(() => void load(controller.signal), 0);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [load]);

  const rows = useMemo(() => {
    const items: Row[] = (data?.items ?? []).flatMap(server => view === "tools"
      ? server.tools.map(tool => ({ id: `${server.server_key}:${tool.name}`, server, tool }))
      : [{ id: server.server_key, server }]);
    const search = query.trim().toLowerCase();
    return items.filter(row => {
      const decision = (row.tool ?? row.server).decision.sanctioned;
      return (!observed || row.server.observed)
        && (status === "all" || (status === "sanctioned" ? decision === true : status === "unsanctioned" ? decision === false : decision === null))
        && [row.server.name, row.server.server_key, row.tool?.name, ...(row.server.catalog?.images ?? []), ...(row.server.catalog?.endpoints.map(endpoint => endpoint.host) ?? [])]
          .some(value => value?.toLowerCase().includes(search));
    }).sort((a, b) => {
      let compared = 0;
      if (sortKey === "last_seen") compared = (a.tool?.last_seen ?? a.server.last_seen ?? 0) - (b.tool?.last_seen ?? b.server.last_seen ?? 0);
      else if (sortKey === "tools") compared = a.server.tools.length - b.server.tools.length;
      else if (sortKey === "rank") compared = (a.server.catalog?.popularity_rank ?? Infinity) - (b.server.catalog?.popularity_rank ?? Infinity);
      else compared = (a.tool?.name ?? a.server.name).localeCompare(b.tool?.name ?? b.server.name);
      return (compared || a.server.name.localeCompare(b.server.name) || a.id.localeCompare(b.id)) * (sortDir === "asc" ? 1 : -1);
    });
  }, [data, view, observed, status, query, sortKey, sortDir]);

  async function save(keys: string[], value: boolean | null, tool?: string) {
    setBusy(true);
    setNotice("");
    setError("");
    try {
      await saveMcpDecision(keys, value, tool);
      setSelected(new Set());
      setNotice(tool && value === null ? "Tool now inherits its server decision." : "MCP decision saved.");
      await load();
    } catch (error) {
      setError(error instanceof Error ? error.message : "Could not save the decision.");
    } finally {
      setBusy(false);
    }
  }

  function resetPageAndSelection() {
    setPage(1);
    setSelected(new Set());
  }

  const columns: Column<Row>[] = [
    {
      header: view === "tools" ? "Tool" : "MCP server",
      sortKey: "name",
      cell: row => {
        const detail = row.tool ? row.server.name : row.server.catalog?.endpoints.map(endpoint => endpoint.host).join(", ")
          || row.server.catalog?.images.join(", ") || "Uncatalogued server · source-scoped identity";
        return (
          <div className="min-w-0 w-36">
            <p className="truncate text-sm font-bold text-foreground" title={row.tool?.name ?? row.server.name}>{row.tool?.name ?? row.server.name}</p>
            <p className="mt-0.5 truncate text-[10px] text-muted-foreground" title={detail}>{detail}</p>
          </div>
        );
      },
    },
    {
      header: "Evidence",
      sortKey: "last_seen",
      cell: row => {
        const lastSeen = row.tool?.last_seen ?? row.server.last_seen;
        return (
          <div className="max-w-48 space-y-1 whitespace-normal text-xs font-medium text-muted-foreground">
            <p>{row.tool ? mcpEvidenceLabel(row.tool.evidence) : row.server.observed ? row.server.evidence.map(mcpEvidenceLabel).join(", ") : "Catalog only · not discovered"}</p>
            <p className="text-[10px]">{lastSeen ? formatDateTime(new Date(lastSeen)) : "No retained observation"}</p>
          </div>
        );
      },
    },
    ...(view === "servers" ? [{
      header: "Tools",
      sortKey: "tools",
      cell: (row: Row) => <span className="font-mono text-xs font-bold tabular-nums text-foreground" title="Reported tools">{row.server.tools.length}</span>,
    } satisfies Column<Row>] : []),
    {
      header: "Catalog reference",
      sortKey: "rank",
      cell: row => row.server.catalog ? (
        <div className="max-w-48 space-y-1 whitespace-normal text-xs font-medium text-muted-foreground">
          <a href={row.server.catalog.source_url} target="_blank" rel="noreferrer" className="text-primary hover:underline">Source</a>
          <p className="max-w-40 text-[10px]">{row.server.catalog.popularity_rank
            ? `#${row.server.catalog.popularity_rank} by Docker pulls · ${row.server.catalog.docker_pulls.toLocaleString()} pulls`
            : "Published remote endpoint"}</p>
        </div>
      ) : <span className="text-xs font-medium text-muted-foreground">Not in catalog</span>,
    },
    {
      header: "Registry decision",
      className: "w-[260px] min-w-[260px] text-right",
      cell: row => {
        const decision = (row.tool ?? row.server).decision;
        const explicit = row.tool ? decision.tool_override : decision.server_sanctioned;
        const label = row.tool ? `${row.server.name} / ${row.tool.name}` : row.server.name;
        return (
          <div className="space-y-1">
            <SanctionSwitch
              sanctioned={decision.sanctioned}
              pending={busy}
              readOnly={!writable}
              name={label}
              onChange={value => void save([row.server.server_key], value, row.tool?.name)}
              onAwaiting={!row.tool && explicit !== null ? () => void save([row.server.server_key], null, row.tool?.name) : undefined}
            />
            {row.tool ? <p className="text-[10px] text-muted-foreground">{decision.decision_source === "tool_override" ? "Tool override" : "Inherited from server"}</p> : null}
            {writable && explicit !== null && row.tool ? (
              <Button
                variant="ghost"
                size="sm"
                className="h-6 px-1 text-[10px] text-muted-foreground hover:text-foreground"
                disabled={busy}
                aria-label={row.tool ? `Inherit server decision for ${label}` : `Clear decision for ${label}`}
                onClick={() => void save([row.server.server_key], null, row.tool?.name)}
              >
                {row.tool ? "Inherit server" : "Clear decision"}
              </Button>
            ) : null}
          </div>
        );
      },
    },
  ];
  const totalPages = Math.max(1, Math.ceil(rows.length / pageSize));
  const currentPage = Math.min(page, totalPages);

  return (
    <div className="space-y-3" aria-label="MCP registry">
      <div role="note" className="rounded-lg border border-border bg-muted/25 px-4 py-3 text-xs leading-relaxed text-muted-foreground">
        <p>Sanction servers here; reported tools inherit the server decision unless an admin sets an override. A tool override takes precedence, including an explicit approval on an unsanctioned server. Tally records decisions; external gateways enforce them.</p>
        {data ? <p className="mt-1">Catalog snapshot {formatDate(`${data.catalog_version}T00:00:00`)}: {data.popularity_basis}</p> : null}
      </div>
      {data?.truncated ? <p role="status" className="text-xs text-amber-700">Inventory exceeds the registry read limit. Some discovered servers or tools may be omitted.</p> : null}
      {error ? <p role="alert" className="text-sm text-destructive">{error} <button onClick={() => void load()} className="underline">Retry</button></p> : null}
      {notice ? <p role="status" className="fixed bottom-5 right-5 z-50 max-w-sm rounded-xl border border-border bg-card px-4 py-2.5 text-xs text-foreground shadow-lg">{notice}</p> : null}
      {selected.size > 100 ? <p role="status" className="text-xs text-muted-foreground">Select at most 100 servers per bulk decision.</p> : null}
      <CustomTable
        data={rows.slice((currentPage - 1) * pageSize, currentPage * pageSize)}
        columns={columns}
        keyExtractor={row => row.id}
        selectionLabel={row => `Select ${row.server.name}`}
        selectedKeys={writable && view === "servers" ? selected : undefined}
        onSelectionChange={writable && view === "servers" ? setSelected : undefined}
        searchValue={query}
        onSearchChange={value => { setQuery(value); resetPageAndSelection(); }}
        searchPlaceholder="Search MCP servers, tools, images or hosts..."
        sortKey={sortKey}
        sortDir={sortDir}
        onSort={key => { setSortKey(key); setSortDir(sortKey === key && sortDir === "asc" ? "desc" : "asc"); setPage(1); }}
        currentPage={currentPage}
        totalPages={totalPages}
        onPageChange={setPage}
        pageSize={pageSize}
        onPageSizeChange={size => { setPageSize(size); setPage(1); }}
        totalItemsCount={rows.length}
        itemsName={view === "tools" ? "tools" : "servers"}
        emptyStateTitle={data ? "No MCP servers or tools matching the filter criteria" : "Loading MCP registry..."}
        emptyStateDescription="Try adjusting your search query or sanction status. Tool names appear only when connector telemetry reports them."
        filters={writable && selected.size > 0 ? (
          <RegistrySelectionActions
            count={selected.size}
            itemsName="servers"
            pending={busy || selected.size > 100}
            onApply={value => void save([...selected].map(String), value)}
          />
        ) : (
          <div className="flex flex-wrap items-center gap-2">
            <div className="w-48">
              <SearchableDropdown options={SANCTION_OPTIONS} value={status} onChange={value => { setStatus(value); resetPageAndSelection(); }} placeholder="Sanction status"/>
            </div>
            <div className="w-44">
              <SearchableDropdown options={INVENTORY_OPTIONS} value={view} onChange={value => { setView(value); resetPageAndSelection(); }} placeholder="MCP inventory type"/>
            </div>
            <label className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
              <input type="checkbox" className="size-4 rounded border-border bg-card accent-primary cursor-pointer" checked={observed} onChange={event => { setObserved(event.target.checked); resetPageAndSelection(); }}/>
              Discovered only
            </label>
            <Button size="sm" variant="outline" className="h-8" aria-label="Refresh MCP registry" disabled={busy} onClick={() => void load()}><RefreshCw className="size-3.5"/></Button>
            {(query || status !== "all" || view !== "servers" || observed) ? (
              <Button
                variant="ghost"
                size="sm"
                className="h-8.5 gap-1.5 text-xs text-muted-foreground hover:text-foreground"
                onClick={() => { setQuery(""); setStatus("all"); setView("servers"); setObserved(false); resetPageAndSelection(); }}
              >
                <SlidersHorizontal className="size-3"/> Reset
              </Button>
            ) : null}
          </div>
        )}
      />
    </div>
  );
}
