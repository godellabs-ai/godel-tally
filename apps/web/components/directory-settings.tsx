"use client";
import { useEffect, useState } from "react";
import { Copy, RefreshCw, UsersRound } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { returnToSignIn } from "../lib/session";
import { formatDateTime } from "../lib/datetime";

type Connection = { id: string; name: string; enabled: boolean; token_prefix: string | null; last_seen_at: string | null; users: number; groups: number; departments: number };
type View = { items: Connection[]; base_url: string };
type Issued = { id: string; token: string; base_url: string };
async function call<T>(path = "", method = "GET", body?: unknown): Promise<T> {
  const response = await fetch(`/api/v1/tally/directory/connections${path}`, { method, cache: "no-store", headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
  if (response.status === 401) returnToSignIn();
  const data = response.status === 204 ? null : await response.json().catch(() => null);
  if (!response.ok) throw new Error(data?.detail ?? data?.error ?? "Directory settings are unavailable.");
  return data as T;
}
/** Loaded with the page so the card renders at its final size; `null` on any failure. */
export async function loadDirectoryView(): Promise<View | null> {
  try { return await call<View>(); } catch { return null; }
}
export type DirectorySettingsView = View;
export function DirectorySettings({ initial = null }: { initial?: View | null }) {
  const [view, setView] = useState<View | null>(initial);
  const [name, setName] = useState("");
  const [issued, setIssued] = useState<Issued | null>(null);
  const [showToken, setShowToken] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [origin, setOrigin] = useState(() => initial && typeof window !== "undefined" ? window.location.origin : "");
  useEffect(() => { if (initial) return; let active = true; void call<View>().then(value => { if (active) { setView(value); setOrigin(window.location.origin); } }, e => { if (active) setError(e.message); }); return () => { active = false; }; }, [initial]);
  async function action(path: string, method: string, body?: unknown) {
    setBusy(true); setError(""); setMessage("");
    try {
      if (method === "GET") {
        setView(await call<View>());
        setOrigin(window.location.origin);
        return;
      }
      const result = await call<Issued | null>(path, method, body);
      if (result?.token) { setIssued(result); setShowToken(false); setName(""); }
      else if (method === "DELETE") { setIssued(null); setMessage("Directory disconnected. Its token is revoked and its profiles are excluded from enrichment."); }
      setView(await call<View>());
      setOrigin(window.location.origin);
    } catch (e) { setError(e instanceof Error ? e.message : "Directory settings could not be updated."); }
    finally { setBusy(false); }
  }
  async function copy(value: string, label: string) {
    try { await navigator.clipboard.writeText(value); setMessage(`${label} copied.`); }
    catch { setError("Copy is unavailable. Select the field text to copy it."); }
  }
  const base = origin + (view?.base_url ?? "/api/v1/tally/scim/v2");
  return <Card className="gap-0 overflow-hidden py-0" aria-label="SCIM directory settings">
    <div className="border-b border-border bg-muted/25 px-5 py-4"><h2 className="flex items-center gap-2 text-sm font-bold"><UsersRound className="size-4 text-primary"/>Directory provisioning (SCIM)</h2><p className="mt-1 text-xs text-muted-foreground">Sync employee profiles, departments and groups from your identity provider to enrich AI activity. Provisioning does not create Tally login accounts or grant access.</p></div>
    <div className="space-y-4 p-5">
      {error ? <p role="alert" className="text-xs text-destructive">{error}</p> : null}
      {message ? <p role="status" className="text-xs text-muted-foreground">{message}</p> : null}
      {!view ? <Button variant="outline" size="sm" disabled={busy} onClick={() => void action("", "GET")}>{error ? "Retry directory settings" : "Loading directory settings…"}</Button> : <>
        <div><label htmlFor="scim-base-url" className="text-xs font-semibold">SCIM tenant URL</label><div className="mt-1 flex gap-2"><Input id="scim-base-url" readOnly value={base}/><Button variant="outline" size="icon" aria-label="Copy SCIM URL" onClick={() => void copy(base, "SCIM URL")}><Copy className="size-4"/></Button></div><p className="mt-1 text-xs text-muted-foreground">Use the externally reachable HTTPS address of this Tally instance in your provider’s provisioning settings.</p></div>
        <form className="flex flex-wrap items-end gap-2" onSubmit={event => { event.preventDefault(); void action("", "POST", { name: name.trim() }); }}><label className="min-w-0 flex-1 text-xs font-semibold">Directory name<Input required maxLength={120} placeholder="Microsoft Entra ID" value={name} onChange={event => setName(event.target.value)} className="mt-1"/></label><Button disabled={busy || !name.trim()} type="submit">Add directory</Button></form>
        {issued ? <div className="space-y-2 rounded-lg border border-primary/30 bg-primary/5 p-4"><p className="text-sm font-semibold">Save this provisioning token</p><p className="text-xs text-muted-foreground">Shown once. Paste it into the provider’s Secret Token or API Token field. Generating a replacement immediately revokes the previous token.</p><div className="flex gap-2"><Input aria-label="SCIM provisioning token" type={showToken ? "text" : "password"} readOnly autoComplete="off" value={issued.token}/><Button variant="outline" size="icon" aria-label="Copy SCIM token" onClick={() => void copy(issued.token, "SCIM token")}><Copy className="size-4"/></Button></div><div className="flex gap-2"><Button size="sm" variant="ghost" onClick={() => setShowToken(old => !old)}>{showToken ? "Hide token" : "Show token"}</Button><Button size="sm" variant="outline" onClick={() => { setIssued(null); setShowToken(false); }}>Done</Button></div></div> : null}
        <p className="text-xs leading-relaxed text-muted-foreground">Map userName, name, emails and active. For departments, map <code className="break-all">urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department</code>. Group membership is synced separately; group names are not treated as departments. SSO setup is not required.</p>
        <div className="flex items-center justify-between"><p className="text-xs font-semibold">Directory connections</p><Button size="sm" variant="ghost" disabled={busy} onClick={() => void action("", "GET")}><RefreshCw className="size-3"/>Refresh directory status</Button></div>
        {!view.items.length ? <p className="text-xs text-muted-foreground">No directories connected yet.</p> : view.items.map(connection => <div key={connection.id} className="space-y-2 rounded-lg border border-border p-4"><div className="flex flex-wrap items-center justify-between gap-2"><p className="text-sm font-semibold">{connection.name}</p><span className="text-xs text-muted-foreground">{connection.enabled ? "Enabled" : "Disconnected"}</span></div><p className="text-xs text-muted-foreground">{connection.users} users · {connection.groups} groups · {connection.departments} departments</p><p className="text-xs text-muted-foreground">{connection.last_seen_at ? `Last provisioning request ${formatDateTime(connection.last_seen_at)}` : "Waiting for the identity provider’s first request"}{connection.token_prefix ? ` · Token ${connection.token_prefix}…` : ""}</p><div className="flex flex-wrap gap-2"><Button size="sm" variant="outline" disabled={busy} onClick={() => void action(`/${connection.id}/token`, "POST")}>{connection.enabled ? "Rotate token" : "Reconnect"}</Button>{connection.enabled ? <Button size="sm" variant="ghost" disabled={busy} onClick={() => void action(`/${connection.id}`, "DELETE")}>Disconnect</Button> : null}</div></div>)}
      </>}
    </div>
  </Card>;
}
