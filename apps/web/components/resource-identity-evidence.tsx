import { eventLabel, type ResourceIdentityContext } from "../lib/event-stream";
import { formatDateTime } from "../lib/datetime";
import { DirectoryEvidence } from "./directory-evidence";

export function ResourceIdentityEvidence({ resource }: { resource?: ResourceIdentityContext | null }) {
  if (!resource || resource.status === "unresolved") return null;
  return <section className="space-y-2 rounded-lg border border-border p-3 text-xs" aria-label="Resource identity correlation">
    <p className="font-semibold">Resource identity · {eventLabel(resource.status)}</p>
    <p className="text-muted-foreground">{resource.status === "ambiguous" ? "Multiple or incomplete identity claims. No identity was selected for the graph. " : ""}{resource.reason}</p>
    {resource.candidates.map(candidate => <div key={`${candidate.connector_instance_id}:${candidate.observation_id}`} className="space-y-1 border-l-2 border-primary/30 pl-2">
      <p className="break-all font-medium">{candidate.identity.email ?? candidate.identity.display_label ?? candidate.identity.source_subject ?? "Identity name not reported"}</p>
      <p className="text-muted-foreground">{eventLabel(candidate.role)} · configuration association</p>
      <p className="text-muted-foreground">{eventLabel(candidate.connector.connector_type)} · {formatDateTime(candidate.observed_at)}</p>
      <DirectoryEvidence directory={candidate.directory}/>
      <details><summary className="cursor-pointer text-muted-foreground">Correlation evidence</summary><pre className="mt-2 overflow-auto whitespace-pre-wrap break-all">{JSON.stringify({ rule: resource.rule, connector: candidate.connector_instance_id, observation: candidate.observation_id, valid_until: candidate.valid_until, identity_reference: candidate.identity.subject_key, source: candidate.source }, null, 2)}</pre></details>
    </div>)}
    {resource.truncated ? <p className="text-muted-foreground">Showing the first 100 claims; the result remains ambiguous.</p> : null}
  </section>;
}
