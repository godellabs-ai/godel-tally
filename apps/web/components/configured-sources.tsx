"use client";

import { Fragment, useEffect, useState } from "react";
import { Plug } from "lucide-react";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { connectorErrorReason } from "../lib/connector-errors";
import { formatDateTime } from "../lib/datetime";
import {
  connectorLabel, getConnectorRuns, setConnectorPaused,
  type ConnectorJob, type ConnectorState, type ConnectorStatesResponse,
} from "../lib/tally";

function RunPage({ connectorId, cursor, onOlder, onNewer }: {
  connectorId: string;
  cursor?: string;
  onOlder: (cursor: string) => void;
  onNewer: () => void;
}) {
  const [page, setPage] = useState<Awaited<ReturnType<typeof getConnectorRuns>>>();
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let active = true;
    void getConnectorRuns(connectorId, cursor).then(result => { if (active) setPage(result); });
    return () => { active = false; };
  }, [connectorId, cursor, attempt]);
  if (page === undefined) return <p role="status">Loading run history…</p>;
  return <section aria-label="Run history" className="space-y-3">
    <h3 className="font-semibold">Run history</h3>
    {page === null ? <div role="alert">Could not load run history. <Button variant="outline" size="sm" onClick={() => { setPage(undefined); setAttempt(value => value + 1); }}>Retry</Button></div>
      : page.items.length === 0 ? <p>No runs recorded yet.</p>
      : <ul className="divide-y">{page.items.map(run => <li key={run.run_id} className="flex flex-wrap gap-x-4 gap-y-1 py-2">
        <time dateTime={run.completed_at}>{formatDateTime(run.completed_at)}</time>
        <span className="capitalize">{run.status}</span>
        <span>{run.records_read.toLocaleString()} read · {run.accepted.toLocaleString()} accepted · {run.rejected.toLocaleString()} rejected</span>
        {run.error_code && <span className="text-destructive">{connectorErrorReason(run.error_code)?.message}</span>}
      </li>)}</ul>}
    <div className="flex gap-2">
      {cursor && <Button variant="outline" size="sm" onClick={onNewer}>Newer runs</Button>}
      {page?.next_cursor && <Button variant="outline" size="sm" onClick={() => onOlder(page.next_cursor!)}>Older runs</Button>}
    </div>
  </section>;
}

function SourceRow({ source, job, canWrite, reload }: {
  source: ConnectorState; job?: ConnectorJob; canWrite: boolean; reload: () => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const [pages, setPages] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const id = source.connector_instance_id;
  const cursor = pages.at(-1);
  const paused = job?.status === "paused";
  async function toggleSchedule() {
    setSaving(true);
    setError("");
    const result = await setConnectorPaused(id, !paused);
    if (!result.ok) setError(result.error);
    reload();
    setSaving(false);
  }
  return <Fragment>
    <tr className="border-t align-top">
      <th scope="row" className="p-3 text-left">
        {connectorLabel(source)}
        {source.sample && <span className="ml-2 text-xs font-normal text-muted-foreground">Evaluation data</span>}
        {source.friendly_name && <div className="text-xs font-normal text-muted-foreground">{source.display_name}</div>}
      </th>
      <td className="p-3 capitalize">{source.health.replaceAll("_", " ")}</td>
      <td className="p-3">{source.organization_parent_id ? "Organization schedule" : job?.leased ? "Running" : paused ? "Paused" : job?.next_run_at ? formatDateTime(job.next_run_at) : "Unscheduled"}</td>
      <td className="p-3">{source.last_success_at ? formatDateTime(source.last_success_at) : "Never"}</td>
      <td className="p-3">
        <div className="flex flex-wrap justify-end gap-2">
          <Button size="sm" variant="outline" aria-expanded={expanded} onClick={() => { setExpanded(!expanded); setPages([]); }}>Run history</Button>
          {canWrite && job && !source.sample && <Button size="sm" variant="outline" disabled={saving || job.leased} onClick={() => void toggleSchedule()}>{paused ? "Resume" : "Pause"}</Button>}
        </div>
        {error && <p role="alert" className="mt-2 text-destructive">{error}</p>}
      </td>
    </tr>
    {expanded && <tr className="border-t bg-muted/30"><td colSpan={5} className="p-4">
      <RunPage key={cursor ?? "first"} connectorId={id} cursor={cursor} onOlder={next => setPages([...pages, next])} onNewer={() => setPages(pages.slice(0, -1))} />
    </td></tr>}
  </Fragment>;
}

export function ConfiguredSources({ data, canWrite, reload }: {
  data: ConnectorStatesResponse; canWrite: boolean; reload: () => void;
}) {
  if (!data.items.length) return <EmptyState variant="card" icon={Plug} title="No configured sources yet" description="Choose a connector from the catalog to add one." />;
  const jobs = new Map(data.jobs.map(job => [job.connector_instance_id, job]));
  return <div className="overflow-x-auto rounded-lg border bg-card">
    <table aria-label="Configured sources" className="w-full text-sm">
      <thead className="bg-muted/50 text-left text-xs text-muted-foreground"><tr>
        {["Source", "Health", "Next run", "Last successful sync", "Actions"].map(label => <th key={label} scope="col" className="p-3 last:text-right">{label}</th>)}
      </tr></thead>
      <tbody>{data.items.map(source => <SourceRow key={source.connector_instance_id} source={source} job={jobs.get(source.connector_instance_id)} canWrite={canWrite} reload={reload} />)}</tbody>
    </table>
  </div>;
}
