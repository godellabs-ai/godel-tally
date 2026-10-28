import { eventLabel, type OAuthObservation, type OAuthContext } from "../lib/event-stream";
import { formatDateTime } from "../lib/datetime";

/** Shared by standalone event/map drawers and Gate's embedded inventory. */
export function OAuthDetails({ evidence: oauth, context }: { evidence: OAuthObservation; context?: OAuthContext | null }) {
  const app = oauth.application, evidence = oauth.evidence;
  const principal = evidence.type === "grant" || evidence.type === "sign_in" || evidence.type === "token_metadata" ? evidence.principal : undefined;
  const fields: Array<[string, string | null | undefined]> = [
    ["Provider", eventLabel(oauth.provider)], ["Tenant", oauth.tenant_id], ["Dataset", eventLabel(oauth.dataset)],
    ["Application", app?.name], ["Source application ID", app?.source_id], ["Client ID", app?.client_id], ["Sign-on protocol", app?.protocol ? eventLabel(app.protocol) : undefined],
    ["Publisher (source reported)", app?.publisher], ["Enabled", app?.enabled == null ? "Not reported" : app.enabled ? "Yes" : "No"],
    ["Identification", app ? `${app.signature_id} · ${app.signature_version} · ${eventLabel(app.match_basis)}` : undefined],
    ["Evidence", eventLabel(evidence.type)], ["State", context ? eventLabel(context.state) : undefined],
    [evidence.type === "token_metadata" ? "Token subject (not actor)" : "Grant / sign-in subject", principal ? `${eventLabel(principal.kind)} · ${principal.identity?.email ?? principal.source_id}` : undefined],
    ["Resource ID", evidence.type === "grant" || evidence.type === "sign_in" ? evidence.resource_id : undefined],
    ["Permissions", evidence.type === "grant" || evidence.type === "token_metadata" ? evidence.permissions.join(", ") || "None reported" : undefined],
    ["Reported status", (evidence.type === "grant" || evidence.type === "token_metadata") && evidence.reported_status ? eventLabel(evidence.reported_status) : undefined],
    ["Issuer", evidence.type === "token_metadata" ? evidence.issuer : undefined],
    ["Token created", evidence.type === "token_metadata" && evidence.created_at ? formatDateTime(evidence.created_at) : undefined],
    ["Token expires", evidence.type === "token_metadata" && evidence.expires_at ? formatDateTime(evidence.expires_at) : undefined],
    ["Explicit revocation time", evidence.type === "grant" ? evidence.revoked_at ? formatDateTime(evidence.revoked_at) : "Not reported" : undefined],
    ["Sign-in result", evidence.type === "sign_in" ? evidence.succeeded ? "Succeeded" : `Failed (code ${evidence.error_code ?? "not reported"})` : undefined],
    ["Collection status", context ? eventLabel(context.collection_status) : evidence.type === "snapshot" ? eventLabel(evidence.status) : undefined],
    ["Records examined", evidence.type === "snapshot" ? String(evidence.examined) : undefined],
    ["Last attempt", context?.last_attempt ? formatDateTime(context.last_attempt) : undefined],
    ["Last complete", context?.last_complete ? formatDateTime(context.last_complete) : "Not recorded"],
    ["Window start", context?.window_start ? formatDateTime(context.window_start) : undefined],
    ["Window end", context?.window_end ? formatDateTime(context.window_end) : undefined],
    ["Parent application", context?.parent_state ? eventLabel(context.parent_state) : undefined],
  ];
  return <section aria-label={app?.client_id === null ? "Application evidence" : "OAuth evidence"} className="border-t border-border p-5 text-sm"><h3 className="font-semibold">{app?.client_id === null ? "Application evidence" : "OAuth evidence"}</h3><p className="my-3 text-xs text-muted-foreground">Application configuration, consent, token metadata and authentication do not establish AI usage or Tally authorization. Grant subjects are not request actors. Token subjects are also associations, not request actors. Token metadata is not a credential value or a sign-in event. Names and domains identify candidates; they do not verify the publisher. “No longer reported” is not proof of revocation.</p><dl className="grid grid-cols-[145px_1fr] gap-3">{fields.filter(([, value]) => value != null).map(([label, value]) => <div key={label} className="contents"><dt className="text-muted-foreground">{label}</dt><dd className="break-words">{value}</dd></div>)}</dl></section>;
}
