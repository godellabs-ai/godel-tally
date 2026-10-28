import { eventLabel, type SaasInventoryObservation, type SaasInventoryContext } from "../lib/event-stream";
import { formatDateTime } from "../lib/datetime";

export function SaasInventoryDetails({ evidence, context }: { evidence: SaasInventoryObservation; context?: SaasInventoryContext | null }) {
  const record = evidence.evidence.type === "record" ? evidence.evidence.value : null;
  const subject = record && record.type !== "managed_agent" ? record.subject : null;
  const progress = evidence.evidence.type === "collection_progress" ? evidence.evidence.value : null;
  const page = evidence.evidence.type === "snapshot_page" ? evidence.evidence.value : null;
  const fields: Array<[string, string | number | null | undefined]> = [
    ["Provider", eventLabel(evidence.provider)], ["Tenant", evidence.tenant_id], ["Scope", `${eventLabel(evidence.scope_kind)} · ${evidence.scope_id}`], ["Dataset", eventLabel(evidence.dataset)],
    ["Current state", record ? eventLabel(context?.state ?? "unknown") : null], ["Collection", progress ? eventLabel(progress.status) : eventLabel(context?.collection_status ?? (page?.final_page ? page.snapshot.status : "not_collected"))],
    ["Step sequence", progress?.sequence], ["Pages in step", progress?.scope_pages], ["Source page", page ? page.page_number + 1 : null], ["Final page", page ? page.final_page ? "Yes" : "No" : null],
    ["Application", record?.application.name], ["Source application ID", record?.application.source_id], ["Source resource ID", record?.source_id],
    ["Reported status", record ? eventLabel(record.status) : null], ["Publisher", record?.application.publisher], ["Version", record?.application.version],
    ["Associated subject", subject ? `${eventLabel(subject.kind)} · ${subject.identity?.email ?? subject.identity?.display_label ?? subject.source_id}` : null],
    ["Plan", record?.type === "seat_assignment" ? record.plan : null], ["Assigned", record?.type === "seat_assignment" && record.assigned_at ? formatDateTime(record.assigned_at) : null],
    ["Pending cancellation", record?.type === "seat_assignment" ? record.pending_cancellation_date : null],
    ["Resource name", record?.type === "managed_agent" ? record.name : null], ["Resource kind", record?.type === "managed_agent" ? eventLabel(record.kind) : null], ["Configured model", record?.type === "managed_agent" ? record.configured_model : null],
    ["Identification", record ? `${record.application.signature_id} · ${record.application.signature_version} · ${eventLabel(record.application.match_basis)}` : null],
    ["Pages", progress ? null : context?.pages], ["Records examined", progress ? null : context?.examined], ["Matching records", progress ? null : context?.matched],
    ["Last complete", progress ? null : context?.last_complete ? formatDateTime(context.last_complete) : "Not recorded"], ["Last attempt", progress ? null : context?.last_attempt ? formatDateTime(context.last_attempt) : "Not recorded"],
  ];
  return <section className="space-y-3 p-4 text-xs" aria-label="SaaS inventory evidence" data-drawer-section="SaaS inventory">
    <p className="font-semibold">SaaS inventory evidence</p>
    <p className="leading-relaxed text-muted-foreground">Installation, seat assignment and configuration do not establish execution, AI requests or MCP invocation. Associated subjects are not request actors. Pending cancellation is not a current removal.</p>
    <dl className="grid grid-cols-[130px_minmax(0,1fr)] gap-2">{fields.filter(([, value]) => value !== null && value !== undefined).map(([label, value]) => <div key={label} className="contents"><dt className="text-muted-foreground">{label}</dt><dd className="min-w-0 break-words">{value}</dd></div>)}</dl>
  </section>;
}
