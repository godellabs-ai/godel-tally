"use client";
import { useMemo, useState } from "react";
import { RefreshCw } from "lucide-react";
import { agentPaths, type AgentNode } from "../../lib/agent-estate";
import { authorizationFilters, type EventAuthorizationStatus, type EventRow } from "../../lib/event-stream";
import { useCurrentUser } from "../../lib/current-user";
import { AgentEstateMap } from "./agent-estate-map";
import { AgentMapDetails } from "./agent-map-details";
import { useAgentEstate } from "./use-agent-estate";
import { EventDetails } from "../event-details";
import { EventStream } from "../event-stream";
import { SampleData } from "../sample-data";

export function ConnectorOverview({ initialStatus = "all", initialQuery = "" }: { initialStatus?: EventAuthorizationStatus; initialQuery?: string }) {
  const [status, setStatus] = useState(initialStatus);
  const [revision, setRevision] = useState(0);
  const [selection, setSelection] = useState<AgentNode | null>(null);
  const [event, setEvent] = useState<EventRow | null>(null);
  const [focus, setFocus] = useState({ query: initialQuery, revision: 0 });
  const user = useCurrentUser();
  const evidence = useAgentEstate(status, revision);
  const paths = useMemo(() => evidence.data ? agentPaths(evidence.data) : [], [evidence.data]);
  function refresh() { setSelection(null); setEvent(null); setRevision(old => old + 1); }
  function investigate(query: string) { setSelection(null); setEvent(null); setStatus("all"); setFocus(old => ({ query, revision: old.revision + 1 })); document.getElementById("findings")?.scrollIntoView({ block: "start" }); }
  return <div className="min-w-0 space-y-6">
    {user?.role === "admin" && status === "all" && evidence.data?.total === 0 && !evidence.loading && !evidence.error ? <SampleData empty onChanged={refresh}/> : null}
    <section aria-label="Agent overview" className="min-w-0 space-y-3" aria-busy={evidence.loading}>
      <AgentEstateMap paths={paths} loading={evidence.loading} onDetails={setSelection} renderToolbar={search => <>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div role="group" aria-label="Map authorization" className="flex flex-wrap gap-2">{authorizationFilters.map(filter => <button type="button" key={filter.value} disabled={evidence.loading} aria-pressed={status === filter.value} onClick={() => { setStatus(filter.value); setSelection(null); }} className={`rounded-full border px-3 py-1.5 text-xs font-semibold ${status === filter.value ? "border-primary bg-primary text-primary-foreground" : "border-border bg-card text-muted-foreground hover:text-foreground"}`}>{filter.value === "all" ? "All activity" : filter.label}</button>)}</div>
          <div className="flex w-full items-center gap-2 sm:ml-auto sm:w-auto">
            {search}
            <button type="button" aria-label="Refresh overview" onClick={refresh} disabled={evidence.loading} className="shrink-0 rounded-lg border border-border bg-card p-2 text-muted-foreground hover:text-foreground disabled:opacity-50"><RefreshCw className={`size-4 ${evidence.loading ? "animate-spin" : ""}`}/></button>
          </div>
        </div>
        {evidence.error ? <p role="alert" className="rounded-lg border border-destructive/25 bg-destructive/5 p-3 text-xs text-destructive">{evidence.error} <button className="underline" onClick={evidence.retry}>Retry map</button></p> : null}
      </>}/>
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground"><p role="status">{evidence.loading ? "Loading event and identity evidence…" : `${evidence.data?.items.length ?? 0} of ${evidence.data?.total ?? 0} retained events loaded${status !== "all" ? " for this authorization filter" : ""}. Search and map counts cover loaded evidence.`}</p>{evidence.loadMore ? <button className="font-medium text-primary disabled:opacity-50" disabled={evidence.loading} onClick={evidence.loadMore}>Load more evidence</button> : null}</div>
    </section>
    <section id="findings" aria-label="Overview findings" className="min-w-0 scroll-mt-20 space-y-3"><EventStream key={focus.revision} initialQuery={focus.query} refreshToken={revision} status={status} onStatusChange={setStatus}/></section>
    <AgentMapDetails node={selection} onClose={() => setSelection(null)} onEvent={row => { setSelection(null); setEvent(row); }} onInvestigate={investigate}/>
    <EventDetails row={event} onClose={() => setEvent(null)} onInvestigate={investigate}/>
  </div>;
}
