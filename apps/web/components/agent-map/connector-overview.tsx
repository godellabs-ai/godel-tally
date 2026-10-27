"use client";
import { useMemo, useState } from "react";
import { agentPaths, type AgentNode } from "../../lib/agent-estate";
import { authorizationFilters, eventPerson, type EventAuthorizationStatus, type EventRow } from "../../lib/event-stream";
import { useCurrentUser } from "../../lib/current-user";
import { AgentEstateMap } from "./agent-estate-map";
import { AgentMapDetails } from "./agent-map-details";
import { useAgentEstate } from "./use-agent-estate";
import { EventDetails } from "../event-details";
import { EventStream } from "../event-stream";
import { SampleData } from "../sample-data";
import { OverviewDataStatus } from "./overview-data-status";

export function ConnectorOverview({ initialStatus = "all", initialQuery = "" }: { initialStatus?: EventAuthorizationStatus; initialQuery?: string }) {
  const [status, setStatus] = useState(initialStatus);
  const [revision, setRevision] = useState(0);
  const [selection, setSelection] = useState<AgentNode | null>(null);
  const [event, setEvent] = useState<EventRow | null>(null);
  const [focus, setFocus] = useState({ query: initialQuery, revision: 0 });
  const user = useCurrentUser();
  const evidence = useAgentEstate(status, revision);
  const paths = useMemo(() => evidence.data ? agentPaths(evidence.data) : [], [evidence.data]);
  function reload() { setRevision(old => old + 1); }
  function refresh() { setSelection(null); setEvent(null); setRevision(old => old + 1); }
  function investigate(query: string) { setSelection(null); setEvent(null); setStatus("all"); setFocus(old => ({ query, revision: old.revision + 1 })); document.getElementById("findings")?.scrollIntoView({ block: "start" }); }
  async function review(node?: AgentNode) {
    if (document.fullscreenElement) await document.exitFullscreen();
    // Only filter a person when the source itself reports that identity. Device owners
    // and correlated identities must not be presented as if they made the request.
    const query = node?.kind === "person" && node.paths.every(path => eventPerson(path.row.event) === node.label) ? node.label : "";
    setSelection(null); setEvent(null); setStatus("authorization_queue");
    setFocus(old => ({ query, revision: old.revision + 1 }));
    window.requestAnimationFrame(() => {
      const findings = document.getElementById("findings");
      findings?.scrollIntoView({ block: "start", behavior: "smooth" });
      findings?.focus({ preventScroll: true });
    });
  }
  return <div className="min-w-0 space-y-6">
    {user?.role === "admin" && status === "all" && evidence.data?.total === 0 && !evidence.loading && !evidence.error ? <SampleData empty onChanged={refresh}/> : null}
    <section aria-label="Agent overview" className="min-w-0 space-y-3" aria-busy={evidence.loading}>
      <AgentEstateMap paths={paths} loading={evidence.loading} onDetails={setSelection} onReview={node => void review(node)} freshness={<OverviewDataStatus data={evidence.data} loading={evidence.loading} revision={revision} onReload={reload}/>} renderToolbar={search => <>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div role="group" aria-label="Map authorization" className="flex min-w-0 flex-nowrap gap-2 overflow-x-auto pb-1">{authorizationFilters.map(filter => <button type="button" key={filter.value} disabled={evidence.loading} aria-pressed={status === filter.value} onClick={() => { if (filter.value === "authorization_queue") void review(); else { setStatus(filter.value); setSelection(null); } }} className={`shrink-0 rounded-full border px-3 py-1.5 text-xs font-semibold ${status === filter.value ? "border-primary bg-primary text-primary-foreground" : "border-border bg-card text-muted-foreground hover:text-foreground"}`}>{filter.value === "all" ? "All activity" : filter.label}</button>)}</div>
          <div className="flex w-full items-center gap-2 sm:ml-auto sm:w-auto">
            {search}
          </div>
        </div>
        {evidence.error ? <p role="alert" className="rounded-lg border border-destructive/25 bg-destructive/5 p-3 text-xs text-destructive">{evidence.error} <button className="underline" onClick={evidence.retry}>Retry map</button></p> : null}
      </>}/>
      <div className="flex min-h-20 flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground lg:min-h-12"><p role="status">{evidence.loading ? "Loading event and identity evidence…" : `${evidence.data?.items.length ?? 0} of ${evidence.data?.total ?? 0} retained events loaded${status !== "all" ? " for this authorization filter" : ""}. Search and map counts cover loaded evidence.`}</p>{evidence.loadMore ? <button className="font-medium text-primary disabled:opacity-50" disabled={evidence.loading} onClick={evidence.loadMore}>Load more evidence</button> : null}</div>
    </section>
    <section id="findings" tabIndex={-1} aria-label="Overview findings" className="min-w-0 scroll-mt-20 space-y-3"><EventStream key={focus.revision} initialQuery={focus.query} refreshToken={revision} pinnedSnapshot={evidence.data?.snapshot} waitingForSnapshot={evidence.loading && !evidence.data} status={status} onStatusChange={setStatus} onReviewed={refresh} onReload={reload}/></section>
    <AgentMapDetails node={selection} onClose={() => setSelection(null)} onEvent={row => { setSelection(null); setEvent(row); }} onInvestigate={investigate}/>
    <EventDetails row={event} onClose={() => setEvent(null)} onInvestigate={investigate} onReviewed={complete => { if (complete) setEvent(null); reload(); }}/>
  </div>;
}
