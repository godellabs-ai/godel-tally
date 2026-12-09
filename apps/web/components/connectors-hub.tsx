"use client";

import * as React from "react";
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  RefreshCw,
  Search,
  SearchX,
  Zap,
} from "lucide-react";
import { createPortal } from "react-dom";

import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { getVendorFromIdentifier, VendorIcon } from "./vendor-icon";
import { ConnectorConfigModal } from "./connector-config-modal";
import { LocalHostScan } from "./local-host-scan";
import { useCurrentUser } from "../lib/current-user";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  deleteConnector,
  getTallyConnectors,
  getConnectorConfiguration,
  syncAllConnectors,
  syncConnector,
  type ConnectorJob,
  type ConnectorState,
  type ConnectorStatesResponse,
} from "../lib/tally";
import {
  CONNECTOR_CATALOG,
  CONNECTOR_CATEGORIES,
  connectorFriendlyName,
  type ConnectorCategoryId,
  type ConnectorSchemaId,
} from "../lib/connector-catalog";
import { CONNECTOR_CATEGORY_ICONS } from "./connector-category-icons";
import { cn } from "@/lib/utils";

type Notice = { kind: "info" | "error"; message: string };

interface ConnectorsHubProps {
  initialData: ConnectorStatesResponse | null;
  activeCategory?: ConnectorCategoryId;
  embedded?: boolean;
  canWrite?: boolean;
  canDelete?: boolean;
  onConfigOpen?: (schemaId: ConnectorSchemaId, connectorId: string | null) => void;
  renderConfigSetup?: (schemaId: ConnectorSchemaId) => React.ReactNode;
  configPermissionHelp?: (schemaId: ConnectorSchemaId) => { title: string; permissions: string[] } | undefined;
  onConfigured?: (schemaId: ConnectorSchemaId, connectorId: string) => Promise<void>;
  organizationTemplates?: Record<string, { console_url: string | null; public_url: string }>;
  /** False on a hosted deployment, whose own cloud identity must not be lent to connectors. */
  collectorIdentityAvailable?: boolean;
}

/**
 * A row that scrolls sideways without a scrollbar. Where more lies out of sight, that edge fades
 * and shows an arrow, so it is clear there are more tabs; the arrow scrolls them into view.
 */
function TabScroller({ children }: { children: React.ReactNode }) {
  const scroller = React.useRef<HTMLDivElement>(null);
  const [edge, setEdge] = React.useState({ before: false, after: false });
  React.useEffect(() => {
    const element = scroller.current;
    if (!element) return;
    const measure = () => setEdge({ before: element.scrollLeft > 2, after: element.scrollLeft + element.clientWidth < element.scrollWidth - 2 });
    const frame = requestAnimationFrame(measure);
    element.addEventListener("scroll", measure, { passive: true });
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => { cancelAnimationFrame(frame); element.removeEventListener("scroll", measure); observer.disconnect(); };
  }, []);
  const by = (direction: 1 | -1) => scroller.current?.scrollBy({ left: direction * Math.max(160, scroller.current.clientWidth * 0.6), behavior: "smooth" });
  const fade = "pointer-events-none absolute top-0 z-10 h-full w-16 transition-opacity";
  const arrow = "absolute top-1/2 z-20 grid size-7 -translate-y-1/2 place-items-center rounded-full border border-border bg-card text-foreground shadow-md transition-opacity hover:bg-accent";
  return <div className="relative min-w-0">
    <div ref={scroller} className="overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden">{children}</div>
    <span aria-hidden="true" className={cn(fade, "left-0 rounded-l-lg bg-gradient-to-r from-card via-card/80 to-transparent", edge.before ? "opacity-100" : "opacity-0")}/>
    <span aria-hidden="true" className={cn(fade, "right-0 rounded-r-lg bg-gradient-to-l from-card via-card/80 to-transparent", edge.after ? "opacity-100" : "opacity-0")}/>
    <button type="button" aria-label="Show earlier categories" tabIndex={-1} onClick={() => by(-1)}
      className={cn(arrow, "left-1", edge.before ? "opacity-100" : "pointer-events-none opacity-0")}><ChevronLeft aria-hidden="true" className="size-4" /></button>
    <button type="button" aria-label="Show more categories" tabIndex={-1} onClick={() => by(1)}
      className={cn(arrow, "right-1", edge.after ? "opacity-100" : "pointer-events-none opacity-0")}><ChevronRight aria-hidden="true" className="size-4" /></button>
  </div>;
}

function StandaloneScan({ onScanned }: { onScanned: () => void }) {
  const user = useCurrentUser();
  return <div className={!user || user.role === "admin" ? "min-h-[140px] md:min-h-[68px]" : undefined}>
    {user && <LocalHostScan isAdmin={user.role === "admin"} onScanned={onScanned} />}
  </div>;
}

export function ConnectorsHub({
  initialData,
  activeCategory,
  embedded = false,
  canWrite: canWriteProp = true,
  canDelete: canDeleteProp = true,
  onConfigOpen,
  renderConfigSetup,
  configPermissionHelp,
  onConfigured,
  organizationTemplates,
  collectorIdentityAvailable = true,
}: ConnectorsHubProps) {
  // The server only lets administrators create, change, pause and delete connectors. Match it
  // here, and stay read-only until the signed-in role is known, so a Member is never offered
  // a form they cannot save.
  const currentUser = useCurrentUser();
  const isAdmin = currentUser?.role === "admin";
  const canWrite = canWriteProp && isAdmin;
  const canDelete = canDeleteProp && isAdmin;
  const [liveItems, setLiveItems] = React.useState<ConnectorState[]>(
    initialData?.items ?? []
  );
  const [jobs, setJobs] = React.useState<ConnectorJob[]>(
    initialData?.jobs ?? []
  );
  const [syncingAll, setSyncingAll] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const [notice, setNotice] = React.useState<Notice | null>(null);

  const [configModalOpen, setConfigModalOpen] = React.useState(false);
  const [configSchemaId, setConfigSchemaId] = React.useState<ConnectorSchemaId | null>(null);
  const [editConnectorId, setEditConnectorId] = React.useState<string | null>(null);
  const [editFriendlyName, setEditFriendlyName] = React.useState<string | null>(null);
  const [editConfiguration, setEditConfiguration] = React.useState<
    Record<string, string> | null | undefined
  >(undefined);
  const [connectorToDelete, setConnectorToDelete] = React.useState<string | null>(null);
  const [credentialReentryRequired, setCredentialReentryRequired] = React.useState(false);
  const configurationRequestId = React.useRef(0);

  const openConfig = (schemaId: ConnectorSchemaId, connector?: ConnectorState) => {
    const requestId = ++configurationRequestId.current;
    onConfigOpen?.(schemaId, connector?.connector_instance_id ?? null);
    setConfigSchemaId(schemaId);
    setEditConnectorId(connector?.connector_instance_id ?? null);
    setEditFriendlyName(connector?.friendly_name ?? null);
    setEditConfiguration(connector ? undefined : null);
    setCredentialReentryRequired(false);
    setConfigModalOpen(true);
    if (connector) {
      void getConnectorConfiguration(connector.connector_instance_id).then((configuration) => {
        if (configurationRequestId.current === requestId) {
          setEditConfiguration(configuration?.fields ?? null);
          setCredentialReentryRequired(Boolean(configuration?.credential_reentry_required));
        }
      });
    }
  };

  const activeConnectors: ConnectorState[] = React.useMemo(() => {
    return liveItems.filter(source => !source.organization_parent_id);
  }, [liveItems]);

  const refreshTimers = React.useRef<number[]>([]);
  React.useEffect(
    () => () => {
      refreshTimers.current.forEach(window.clearTimeout);
    },
    []
  );

  const refreshNow = React.useCallback(async () => {
    const data = await getTallyConnectors();
    if (!data) return;
    setLiveItems(data.items);
    setJobs(data.jobs);
  }, []);

  // Triggering a sync only brings the schedule due: the collector claims it on its next poll
  // (five seconds by default) and the run itself takes a little longer. Re-read a few times so
  // the cards land on the real outcome instead of leaving the page on a permanent poll.
  const trackQueuedRuns = React.useCallback(() => {
    refreshTimers.current.forEach(window.clearTimeout);
    refreshTimers.current = [3_000, 8_000, 15_000, 30_000].map((delay) =>
      window.setTimeout(() => {
        void refreshNow();
      }, delay)
    );
  }, [refreshNow]);

  async function handleSyncAll() {
    setSyncingAll(true);
    setNotice(null);
    const result = await syncAllConnectors();
    setSyncingAll(false);
    if (!result.ok) {
      setNotice({ kind: "error", message: result.error });
      return;
    }
    const { triggered, skipped_leased, skipped_paused } = result.data;
    const skipped = [
      skipped_leased > 0 ? `${skipped_leased} already running` : null,
      skipped_paused > 0 ? `${skipped_paused} paused` : null,
    ]
      .filter(Boolean)
      .join(" · ");
    setNotice({
      kind: "info",
      message:
        triggered === 0
          ? `No feed was queued${skipped ? ` — ${skipped}.` : "; nothing is scheduled yet."}`
          : `Queued ${triggered} feed${triggered === 1 ? "" : "s"}; the collector picks them up within seconds${skipped ? ` · skipped ${skipped}` : ""}.`,
    });
    await refreshNow();
    trackQueuedRuns();
  }

  async function handleSyncOne(connectorId: string) {
    setNotice(null);
    const result = await syncConnector(connectorId);
    if (result.ok) {
      await refreshNow();
      trackQueuedRuns();
    }
    return result;
  }

  async function handleDelete(connectorId: string) {
    setDeleting(true);
    setNotice(null);
    const result = await deleteConnector(connectorId);
    setDeleting(false);
    // Close the confirmation either way: the outcome is reported in the page banner, which the
    // dialog overlay would otherwise cover.
    setConnectorToDelete(null);
    if (!result.ok) {
      setNotice({ kind: "error", message: `Could not delete this connector: ${result.error}` });
      return;
    }
    setLiveItems((prev) => prev.filter((conn) => conn.connector_instance_id !== connectorId));
    setJobs((prev) => prev.filter((job) => job.connector_instance_id !== connectorId));
    if (editConnectorId === connectorId) {
      setEditConnectorId(null);
      setEditFriendlyName(null);
      setEditConfiguration(null);
    }
    setNotice({
      kind: "info",
      message: `Deleted ${connectorFriendlyName(result.data)} and ${result.data.runs_deleted} sync receipt${result.data.runs_deleted === 1 ? "" : "s"}. Existing findings remain, but this connector is no longer linked to them.`,
    });
    await refreshNow();
  }

  const syncButton = !embedded ? <Button
              variant="outline"
              size="sm"
              onClick={() => void handleSyncAll()}
              disabled={syncingAll}
              aria-label={syncingAll ? "Syncing all feeds" : "Sync all feeds"}
              title="Sync all feeds"
              className="h-8 shrink-0 gap-1.5 rounded-lg bg-card px-2.5 shadow-xs"
            >
              <RefreshCw className={`size-3.5 ${syncingAll ? "animate-spin" : ""}`} />
              <span className="hidden text-xs font-semibold sm:inline">{syncingAll ? "Syncing…" : "Sync all"}</span>
            </Button> : null;

  const [query, setQuery] = React.useState("");
  const [tab, setTab] = React.useState<string>(CONNECTOR_CATEGORIES[0]?.id ?? "ai-platforms");
  const activeCategoryInfo = CONNECTOR_CATEGORIES.find((category) => category.id === (activeCategory ?? tab));
  const searching = query.trim().length > 0;
  const results = React.useMemo(() => {
    const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    if (!words.length) return [];
    return CONNECTOR_CATALOG.flatMap((item) => {
      const label = CONNECTOR_CATEGORIES.find((category) => category.id === item.category)?.label ?? "";
      const text = `${item.title} ${item.description} ${item.vendorIdentifier} ${label}`.toLowerCase();
      return words.every((word) => text.includes(word)) ? [{ item, label }] : [];
    });
  }, [query]);
  // Sync all sits in the page header beside the theme toggle; inline only if the header has no slot.
  const slot = React.useSyncExternalStore(() => () => {}, () => document.getElementById("topbar-slot"), () => null);

  const renderCard = (item: (typeof CONNECTOR_CATALOG)[number], categoryLabel: string) => {
                    const vendor = getVendorFromIdentifier(item.vendorIdentifier);
                    const matching = activeConnectors.filter(connector => item.connectorTypes.includes(connector.connector_type));
                    const configured = matching.filter(connector => !connector.sample);
                    const hasSamples = matching.some(connector => connector.sample);
                    const healthy = configured.some((connector) => connector.health === "healthy");
                    const needsAttention =
                      configured.length > 0 &&
                      configured.some((connector) => connector.health === "error");
                    const statusLabel = needsAttention
                      ? "Needs attention"
                      : healthy
                        ? "Connected"
                        : "Configured";
                    return (
                    <GlareCard
                      key={item.schemaId}
                      onClick={canWrite || configured.length > 0 ? () => openConfig(item.schemaId, configured[0]) : undefined}
                    >
                      <div className="flex items-start gap-3">
                        <span className="flex size-12 shrink-0 items-center justify-center rounded-xl border border-border bg-white shadow-sm transition-transform duration-300 group-hover:scale-105">
                          <VendorIcon vendor={vendor} className="size-6" />
                        </span>
                        <div className="min-w-0">
                          <h3 className="font-semibold text-foreground transition-colors group-hover:text-primary">
                            {item.title}
                          </h3>
                          {configured.length > 0 ? (
                            <span
                              className={cn(
                                "inline-flex items-center gap-1.5 text-xs",
                                needsAttention
                                  ? "text-destructive"
                                  : healthy
                                    ? "text-emerald-600 dark:text-emerald-400"
                                    : "text-muted-foreground",
                              )}
                            >
                              <span
                                className={cn(
                                  "size-1.5 rounded-full",
                                  needsAttention
                                    ? "bg-destructive"
                                    : healthy
                                      ? "bg-emerald-500"
                                      : "bg-muted-foreground",
                                )}
                              />
                              {statusLabel}
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
                              <Zap className="size-3" /> {hasSamples ? "Evaluation data available" : "Ready to connect"}
                            </span>
                          )}
                        </div>
                      </div>

                      <p className="mt-4 min-h-10 line-clamp-3 text-sm leading-relaxed text-muted-foreground">
                        {item.description}
                      </p>

                      <div className="mt-auto flex items-center justify-between border-t border-border/60 pt-4">
                        <span className="rounded-md border border-border bg-muted/60 px-2.5 py-1 text-[11px] font-medium text-muted-foreground">
                          {categoryLabel}
                        </span>
                        {configured.length > 0 ? (
                          <button type="button"
                            aria-label={`View ${item.title} connections`}
                            onClick={event => { event.stopPropagation(); openConfig(item.schemaId, configured[0]); }}
                            className={cn(
                              "inline-flex items-center gap-1.5 text-xs font-medium",
                              needsAttention
                                ? "text-destructive"
                                : "text-emerald-600 dark:text-emerald-400",
                            )}
                          >
                            {needsAttention ? (
                              <AlertCircle className="size-3.5" />
                            ) : (
                              <CheckCircle2 className="size-3.5" />
                            )}
                            {configured.length.toLocaleString()} configured
                          </button>
                        ) : canWrite ? (
                          <Button
                            variant="ghost"
                            size="sm"
                            className="font-medium text-primary hover:text-primary"
                            onClick={(event) => {
                              event.stopPropagation();
                              openConfig(item.schemaId);
                            }}
                          >
                            Connect <ArrowRight className="size-4" />
                          </Button>
                        ) : null}
                      </div>
                    </GlareCard>
                    );
  };

  return (
    <div className="space-y-6">
      {notice && (
        <div
          className={cn(
            "flex items-start gap-2 rounded-xl border p-3 text-xs",
            notice.kind === "error"
              ? "border-destructive/40 bg-destructive/5 text-destructive"
              : "border-primary/30 bg-primary/5 text-foreground"
          )}
        >
          {notice.kind === "error" ? (
            <AlertCircle className="mt-0.5 size-3.5 shrink-0" />
          ) : (
            <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-primary" />
          )}
          <p className="flex-1 leading-relaxed">{notice.message}</p>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-[10px] font-bold uppercase tracking-wider text-muted-foreground hover:text-foreground"
          >
            Dismiss
          </button>
        </div>
      )}

      {syncButton ? slot ? createPortal(syncButton, slot) : <div className="flex justify-end">{syncButton}</div> : null}

      {/* Reserve the scan card's height (administrators see its action) until the account and the
          card's own data have loaded, so the catalog below does not jump. */}
      {!embedded && <StandaloneScan onScanned={() => void refreshNow()} />}

      {/* Available integrations */}
      <div id="integration-catalog" className="space-y-4">
        {activeConnectors.some(connector => connector.sample) ? <p className="text-xs text-muted-foreground">Evaluation data is installed. Connect a source to collect live activity.</p> : null}
        <Tabs value={activeCategory ?? tab} onValueChange={setTab}>
          {!embedded ? <div className="flex min-w-0 flex-col gap-3">
            {/* One row of equal, compact tabs; it scrolls sideways when the window is narrow. */}
            <TabScroller>
              <TabsList aria-label="Connector categories" className="inline-flex h-9 w-max items-center gap-1 rounded-lg border border-border bg-card p-1">
                {CONNECTOR_CATEGORIES.map((category) => {
                  const Icon = CONNECTOR_CATEGORY_ICONS[category.id];
                  return (
                    <TabsTrigger
                      key={category.id}
                      value={category.id}
                      title={category.description}
                      onClick={(event) => { setQuery(""); event.currentTarget.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "nearest" }); }}
                      className="h-7 flex-none gap-1.5 rounded-md px-2.5 text-xs font-medium text-muted-foreground hover:bg-muted hover:text-foreground data-[state=active]:bg-primary data-[state=active]:text-primary-foreground data-[state=active]:shadow-none"
                    >
                      <Icon className="size-3.5 shrink-0" />
                      {category.label}
                    </TabsTrigger>
                  );
                })}
              </TabsList>
            </TabScroller>
            <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
              <div className="min-w-0">
                <h2 className="text-sm font-bold text-foreground">{searching ? "Search results" : activeCategoryInfo?.label}</h2>
                <p className="mt-0.5 text-xs text-muted-foreground">{searching ? "Across every category." : activeCategoryInfo?.description}</p>
              </div>
              <label className="relative block w-full sm:w-72">
                <Search aria-hidden="true" className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <input
                  type="search"
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder="Search all connectors"
                  aria-label="Search connectors"
                  className="h-9 w-full rounded-lg border border-border bg-card pl-8 pr-2.5 text-xs placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/30"
                />
              </label>
            </div>
          </div> : null}

          {!embedded && searching ? <div className="mt-4 space-y-3">
            <p className="text-xs text-muted-foreground" role="status">{results.length === 0 ? `No connector matches “${query.trim()}”.` : `${results.length} connector${results.length === 1 ? "" : "s"} match “${query.trim()}”.`}</p>
            {results.length === 0 ? <EmptyState variant="card" icon={SearchX} title="No connectors found" description="Try a vendor name or a different word." action={<Button size="sm" variant="outline" onClick={() => setQuery("")}>Clear search</Button>} /> : <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">{results.map(({ item, label }) => renderCard(item, label))}</div>}
          </div> : null}

          {(embedded || !searching) ? CONNECTOR_CATEGORIES.map((category) => {
            const items = CONNECTOR_CATALOG.filter((item) => item.category === category.id);
            return (
              <TabsContent
                key={category.id}
                value={category.id}
                className={cn("space-y-5", embedded ? "mt-0" : "mt-5")}
              >
                <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
                  {items.map((item) => renderCard(item, category.label))}

                </div>

              </TabsContent>
            );
          }) : null}
        </Tabs>
      </div>

      {/* Delete Confirmation Dialog */}
      <Dialog
        open={!!connectorToDelete}
        onOpenChange={(open) => {
          if (!open && !deleting) setConnectorToDelete(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Delete Connector</DialogTitle>
            <DialogDescription>
              This permanently removes the connector&apos;s configuration, credentials, history, and
              links from findings. Existing provider and model findings remain until you remove them
              from Settings.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              variant="outline"
              disabled={deleting}
              onClick={() => setConnectorToDelete(null)}
            >
              Cancel
            </Button>
            <Button
              variant="destructive"
              disabled={deleting}
              onClick={() => {
                if (connectorToDelete) void handleDelete(connectorToDelete);
              }}
            >
              {deleting ? "Deleting..." : "Delete"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Configuration Modal */}
      <ConnectorConfigModal
        open={configModalOpen}
        canWrite={canWrite}
        onOpenChange={setConfigModalOpen}
        schemaId={configSchemaId}
        setupContent={configSchemaId ? renderConfigSetup?.(configSchemaId) : undefined}
        permissionsOverride={configSchemaId ? configPermissionHelp?.(configSchemaId)?.permissions : undefined}
        permissionTitle={configSchemaId ? configPermissionHelp?.(configSchemaId)?.title : undefined}
        onConfigured={configSchemaId && onConfigured ? (connectorId) => onConfigured(configSchemaId, connectorId) : undefined}
        existingConnectorId={editConnectorId}
        existingFriendlyName={editFriendlyName}
        existingConfiguration={editConfiguration}
        credentialReentryRequired={credentialReentryRequired}
        organizationTemplates={organizationTemplates}
        collectorIdentityAvailable={collectorIdentityAvailable}
        configuredConnectors={
          configSchemaId
            ? activeConnectors.filter((connector) =>
                !connector.sample && CONNECTOR_CATALOG.find((item) => item.schemaId === configSchemaId)?.connectorTypes.includes(
                  connector.connector_type,
                ),
              )
            : []
        }
        jobs={jobs}
        onSelectConnector={(connector) => {
          if (configSchemaId) openConfig(configSchemaId, connector);
        }}
        onNewConnector={canWrite && configSchemaId ? () => openConfig(configSchemaId) : undefined}
        onSyncConnector={canWrite ? handleSyncOne : undefined}
        onDeleteConnector={canDelete ? setConnectorToDelete : undefined}
        onSuccess={() => {
          void refreshNow();
        }}
      />
    </div>
  );
}

function GlareCard({
  children,
  className,
  onClick,
}: {
  children: React.ReactNode;
  className?: string;
  onClick?: (e: React.MouseEvent<HTMLDivElement>) => void;
}) {
  return (
    <div
      onClick={onClick}
      className={cn(
        "card-surface group relative flex flex-col overflow-hidden p-5",
        onClick && "card-surface-hover cursor-pointer",
        className
      )}
    >
      <div className="card-glare-shine-wrapper">
        <div className="card-glare-shine" />
      </div>

      <div className="relative z-10 flex h-full flex-col justify-between">
        {children}
      </div>
    </div>
  );
}
