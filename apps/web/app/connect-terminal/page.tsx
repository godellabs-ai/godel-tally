"use client";

import { useEffect, useState } from "react";
import { Check, ShieldAlert, TerminalSquare, X } from "lucide-react";
import { Brand } from "@/components/brand";
import { authFetch } from "@/lib/session";
import { askedAgo, normalizeCode, refusalMessage, type DeviceRequest } from "@/lib/terminal-login";

type Step = "loading" | "ask" | "review" | "approved" | "denied" | "gone";

const button = "w-full rounded-lg px-4 py-2.5 text-sm font-semibold transition disabled:opacity-50";
const primary = `${button} bg-gradient-to-r from-[#6a4cff] to-[#8b6bff] text-white shadow-lg shadow-primary/30 hover:brightness-110`;

/** Where `tally login` sends people: confirm that the code shown in the terminal is the one on
 * this page, then approve. Signed-out visitors go through the normal sign-in and come back here. */
export default function ConnectTerminalPage() {
  const [step, setStep] = useState<Step>("loading");
  const [request, setRequest] = useState<DeviceRequest | null>(null);
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  // Read once, after mount: the page is statically exported, so the query is not known earlier.
  const [now, setNow] = useState(0);

  async function look(code: string) {
    setBusy(true); setError("");
    try {
      const response = await authFetch(`device/${encodeURIComponent(code)}`, { cache: "no-store", signal: AbortSignal.timeout(8000) });
      if (!response.ok) {
        setError(refusalMessage(response.status, (await response.json().catch(() => ({})))?.error));
        setStep(response.status === 404 ? "gone" : "ask");
        return;
      }
      const found = await response.json() as DeviceRequest;
      setRequest(found); setNow(Date.now());
      setStep(found.status === "pending" ? "review" : found.status === "approved" || found.status === "used" ? "approved" : found.status === "denied" ? "denied" : "gone");
      if (found.status === "expired") setError(refusalMessage(404));
    } catch { setError("Tally could not be reached. Reload this page to try again."); setStep("ask"); }
    finally { setBusy(false); }
  }

  useEffect(() => {
    const code = normalizeCode(new URLSearchParams(window.location.search).get("code"));
    // Start from a timer so state is not set synchronously while the page mounts.
    const timer = window.setTimeout(() => { if (code) void look(code); else setStep("ask"); }, 0);
    return () => window.clearTimeout(timer);
  }, []);

  async function decide(approve: boolean) {
    if (!request) return;
    setBusy(true); setError("");
    try {
      const response = await authFetch(`device/${encodeURIComponent(request.user_code)}/${approve ? "approve" : "deny"}`, { method: "POST", signal: AbortSignal.timeout(8000) });
      if (!response.ok) { setError(refusalMessage(response.status, (await response.json().catch(() => ({})))?.error)); if (response.status === 404) setStep("gone"); return; }
      setStep(approve ? "approved" : "denied");
    } catch { setError("Tally could not be reached. Try again."); }
    finally { setBusy(false); }
  }

  function submitTyped(event: React.FormEvent) {
    event.preventDefault();
    const code = normalizeCode(typed);
    if (!code) { setError("That is not a code from the terminal. It looks like WDJB-MJHT."); return; }
    history.replaceState(null, "", `/connect-terminal?code=${code}`);
    void look(code);
  }

  return <div className="fixed inset-0 z-50 grid place-items-center overflow-y-auto bg-background px-4 py-10">
    <main className="w-full max-w-md rounded-2xl border border-border bg-card p-8 shadow-xl">
      <Brand />
      <div className="mt-8 flex items-center gap-3">
        <span className="grid size-11 shrink-0 place-items-center rounded-xl bg-primary/10 text-primary"><TerminalSquare aria-hidden="true" className="size-6" /></span>
        <h1 className="text-xl font-bold">{step === "approved" ? "You’re connected" : step === "denied" ? "Sign-in denied" : step === "gone" ? "This code has ended" : step === "ask" ? "Connect your terminal" : "Sign in your terminal?"}</h1>
      </div>

      {step === "loading" && <p role="status" className="mt-6 text-sm text-muted-foreground">Checking the code…</p>}

      {step === "ask" && <form onSubmit={submitTyped} className="mt-5">
        <p className="text-sm text-muted-foreground">Run <code className="rounded bg-muted px-1.5 py-0.5 text-foreground">tally login</code> in your terminal. It shows a code. Type it here.</p>
        <label className="mt-5 block text-[11px] font-semibold uppercase tracking-wider text-foreground/70">Code from your terminal
          <input value={typed} onChange={event => setTyped(event.target.value)} autoFocus autoComplete="off" spellCheck={false} maxLength={12} placeholder="WDJB-MJHT"
            className="mt-1 w-full rounded-lg border border-border bg-background/70 px-3 py-3 text-center font-mono text-xl tracking-[0.25em] focus:border-primary focus:outline-none focus:ring-4 focus:ring-primary/15" />
        </label>
        {error && <p role="alert" className="mt-3 text-sm text-destructive">{error}</p>}
        <button type="submit" disabled={busy || !typed.trim()} className={`${primary} mt-5`}>Continue</button>
      </form>}

      {step === "review" && request && <>
        <p className="mt-5 text-sm text-muted-foreground">A terminal is asking to sign in as <strong className="text-foreground">{request.signed_in_as}</strong>. Check that this is the code your terminal shows.</p>
        <p aria-label={`Code ${request.user_code}`} className="mt-5 rounded-xl border border-border bg-muted/50 py-5 text-center font-mono text-3xl font-bold tracking-[0.3em]">{request.user_code}</p>
        <dl className="mt-5 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
          <dt className="text-muted-foreground">Computer</dt><dd className="truncate font-medium" title={request.label}>{request.label}</dd>
          <dt className="text-muted-foreground">Asked</dt><dd className="font-medium">{askedAgo(request.created_at, now || Date.parse(request.created_at))}</dd>
          <dt className="text-muted-foreground">From address</dt><dd className="font-mono font-medium">{request.client_ip}</dd>
        </dl>
        <p className="mt-5 flex gap-2 rounded-lg bg-amber-500/10 p-3 text-sm text-foreground"><ShieldAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-amber-600" /><span>Only approve if you just ran <code className="rounded bg-muted px-1">tally login</code> and the code above matches. If you did not, choose Deny.</span></p>
        {error && <p role="alert" className="mt-3 text-sm text-destructive">{error}</p>}
        <div className="mt-6 grid grid-cols-2 gap-3">
          <button type="button" disabled={busy} onClick={() => void decide(false)} className={`${button} border border-border hover:bg-muted`}>Deny</button>
          <button type="button" disabled={busy} onClick={() => void decide(true)} className={primary}>Approve</button>
        </div>
      </>}

      {step === "approved" && <div role="status" className="mt-5">
        <p className="flex items-center gap-2 text-sm font-medium text-emerald-600"><Check aria-hidden="true" className="size-4" />Approved{request ? ` as ${request.signed_in_as}` : ""}.</p>
        <p className="mt-2 text-sm text-muted-foreground">Go back to your terminal. It signs in by itself. You can close this tab.</p>
      </div>}

      {step === "denied" && <div role="status" className="mt-5">
        <p className="flex items-center gap-2 text-sm font-medium"><X aria-hidden="true" className="size-4" />The terminal was not signed in.</p>
        <p className="mt-2 text-sm text-muted-foreground">If this was not you, nothing more is needed. You can close this tab.</p>
      </div>}

      {step === "gone" && <div className="mt-5">
        <p role="alert" className="text-sm text-muted-foreground">{error || refusalMessage(404)}</p>
        <button type="button" onClick={() => { setError(""); setTyped(""); setRequest(null); history.replaceState(null, "", "/connect-terminal"); setStep("ask"); }} className={`${button} mt-5 border border-border hover:bg-muted`}>Enter a different code</button>
      </div>}
    </main>
  </div>;
}
