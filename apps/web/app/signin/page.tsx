"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Cable, Network, ShieldCheck } from "lucide-react";
import { Contours } from "@/components/start-page";
import { Brand } from "@/components/brand";
import { PasswordField } from "@/components/password-field";
import { ResourceLinks } from "@/components/resource-links";
import { safeReturnPath } from "@/lib/session";

type Status = { first_user_registration_open: boolean; email_configured: boolean; user?: SignedIn | null };
type SignedIn = { email: string; display_name: string };

/** Where to return after signing in: a same-origin path only, never another site. */
function safeNext() {
  return safeReturnPath(new URLSearchParams(window.location.search).get("next"), window.location.origin);
}

export default function SignInPage() {
  const router = useRouter();
  const [status, setStatus] = useState<Status | null>(null);
  // An existing session is shown, never silently kept behind a failed sign-in.
  const [signedIn, setSignedIn] = useState<SignedIn | null>(null);
  const [invite, setInvite] = useState("");
  const [register, setRegister] = useState(false);
  const [email, setEmail] = useState("");
  const [firstName, setFirstName] = useState("");
  const [lastName, setLastName] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [resumed, setResumed] = useState(false);
  const alertRef = useRef<HTMLParagraphElement>(null);
  // The submit button is disabled while the request runs, which drops focus to <body>; a failed
  // attempt moves it to the error so keyboard and screen-reader users land on the message.
  useEffect(() => { if (error) alertRef.current?.focus(); }, [error]);

  useEffect(() => {
    let active = true;
    const timer = window.setTimeout(() => {
      const token = new URLSearchParams(window.location.hash.slice(1)).get("invite");
      if (token && /^[a-f0-9]{64}$/.test(token)) { setInvite(token); setRegister(true); history.replaceState(null, "", "/signin"); }
      setResumed(new URLSearchParams(window.location.search).has("next"));
    }, 0);
    let retry = 0;
    const loadStatus = () => {
      void fetch("/api/v1/auth/status", { cache: "no-store", signal: AbortSignal.timeout(4000) })
        .then(response => { if (!response.ok) throw new Error("Authentication unavailable"); return response.json(); })
        .then((value: Status) => {
          if (!active) return;
          // Status only needs retrying while authentication is unreachable.
          window.clearInterval(retry);
          setSignedIn(value.user ?? null);
          setStatus(value); setError(current => current === "Tally authentication is unavailable. Retrying…" ? "" : current);
          if (value.first_user_registration_open) setRegister(true);
        })
        .catch(() => { if (active) setError("Tally authentication is unavailable. Retrying…"); });
    };
    loadStatus();
    retry = window.setInterval(() => { if (active) loadStatus(); }, 6000);
    return () => { active = false; window.clearTimeout(timer); window.clearInterval(retry); };
  }, []);

  async function submit(event: React.FormEvent) {
    event.preventDefault(); setBusy(true); setError("");
    try {
      const response = await fetch(`/api/v1/auth/${register ? "register" : "login"}`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify(register ? { email, first_name: firstName.trim(), last_name: lastName.trim(), password, invitation_token: invite || undefined } : { email, password }),
        signal: AbortSignal.timeout(10000),
      });
      // The first administrator has nothing set up yet, so they start on the setup page.
      const firstAdmin = register && status?.first_user_registration_open === true;
      // Any earlier session ended with this attempt, whether or not it succeeded.
      setSignedIn(null);
      if (!response.ok) throw new Error((await response.json()).error || "Sign in failed");
      if (register) {
        setRegister(false);
        setStatus(current => current ? { ...current, first_user_registration_open: false } : current);
      }
      const session = await fetch("/api/v1/auth/me", { cache: "no-store" });
      if (!session.ok) throw new Error(register
        ? "Your account was created, but Tally could not confirm your session. Try signing in."
        : "Tally could not confirm your session. Please try signing in again.");
      const target = safeNext();
      router.replace(firstAdmin && target === "/" ? "/start" : target); router.refresh();
    } catch (cause) { setError(cause instanceof Error ? cause.message : "Sign in failed"); }
    finally { setBusy(false); }
  }

  async function signOut() {
    setBusy(true);
    try {
      const response = await fetch("/api/v1/auth/logout", { method: "POST" });
      if (!response.ok) throw new Error("Could not sign out. Please try again.");
      setSignedIn(null); router.refresh();
    } catch { setError("Could not sign out. Please try again."); }
    finally { setBusy(false); }
  }

  const first = status?.first_user_registration_open;
  const button = "w-full rounded-lg px-4 py-2.5 text-sm font-semibold transition disabled:opacity-50";
  const primaryButton = `${button} bg-gradient-to-r from-[#6a4cff] to-[#8b6bff] text-white shadow-lg shadow-primary/30 hover:brightness-110`;
  const field = "mt-1 w-full rounded-lg border border-border bg-background/70 px-3 py-2 text-sm placeholder:text-muted-foreground/70 focus:border-primary focus:outline-none focus:ring-4 focus:ring-primary/15";
  const label = "block text-[11px] font-semibold uppercase tracking-wider text-foreground/70";
  return <div className="fixed inset-0 z-50 grid overflow-y-auto bg-background lg:grid-cols-2">
    <aside className="relative hidden min-h-screen overflow-hidden bg-[#5339d6] text-white lg:block">
      <div className="absolute inset-0 -scale-x-100"><Contours /></div>
      <div className="relative z-10 flex min-h-full flex-col justify-center px-14 py-16 xl:px-20">
        <div className="mx-auto w-full max-w-lg">
          <p className="text-xs font-bold uppercase tracking-[0.2em] text-white/70">Gödel Tally</p>
          <h2 className="mt-4 text-4xl font-bold leading-[1.12] tracking-tight xl:text-[2.75rem]">Know which AI is in your organization.<br />Know who is using it.</h2>
          <p className="mt-5 text-lg leading-relaxed text-white/80">Open-source AI discovery, inventory, and governance — without storing prompts or responses.</p>
          <ul className="mt-9 space-y-3.5">
            {([[Cable, "Connect the sources you already have", "Okta, Microsoft, Google, network and MDM metadata."], [Network, "Follow the relationships", "People, devices, agents, MCP servers, providers and models."], [ShieldCheck, "See what is sanctioned", "Approve providers and models. Flag the rest."]] as const).map(([Icon, title, text]) =>
              <li key={title} className="flex gap-3.5"><span className="grid size-10 shrink-0 place-items-center rounded-xl bg-white/15 ring-1 ring-white/25"><Icon aria-hidden="true" className="size-5" /></span><span><span className="block text-[15px] font-semibold">{title}</span><span className="block text-sm text-white/70">{text}</span></span></li>)}
          </ul>
        </div>
      </div>
    </aside>
    <main className="flex min-h-screen flex-col items-center justify-center bg-background px-4 py-8">
      <div className="w-full max-w-[26rem] rounded-2xl border border-border bg-card px-8 py-6 shadow-lg">
        <div className="text-center">
          <Brand />
        </div>
        {signedIn ? <>
          <h1 className="mt-5 text-xl font-bold">You’re signed in</h1>
          <p className="mt-2 text-sm text-muted-foreground">Signed in as {signedIn.display_name} ({signedIn.email}).{invite ? " Sign out to accept this invitation with another account." : ""}</p>
          {error && <p role="alert" className="mt-4 text-sm text-destructive">{error}</p>}
          <div className="mt-6 space-y-3">
            {!invite && <button type="button" onClick={() => { router.replace(safeNext()); router.refresh(); }} className={primaryButton}>Continue to Tally</button>}
            <button type="button" onClick={() => void signOut()} disabled={busy} className={`${button} border border-border hover:bg-muted`}>Sign out</button>
          </div>
        </> : <>
          {!first && !invite && <div role="tablist" aria-label="Authentication mode" className="mt-5 grid grid-cols-2 rounded-xl bg-muted p-1 text-sm font-semibold">
            {([["Sign In", false], ["Register", true]] as const).map(([name, value]) =>
              <button key={name} type="button" role="tab" aria-selected={register === value} onClick={() => { setRegister(value); setError(""); }}
                className={`rounded-lg py-2 transition ${register === value ? "bg-card text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"}`}>{name}</button>)}
          </div>}
          <h1 className="mt-5 text-xl font-bold">{first ? "Create the first Tally administrator" : register ? "Accept your Tally invitation" : "Sign in to Tally"}</h1>
          <p className="mt-2 text-sm text-muted-foreground">{first ? "The first account is the Tally administrator and invites everyone else." : register ? "Use the email address on your invitation." : "Enter your work email and password to continue."}</p>
          {resumed && !signedIn && <p role="status" className="mt-3 rounded-md bg-primary/10 p-3 text-sm">Your session ended. Sign in to continue where you left off.</p>}
          <form onSubmit={submit} className="mt-4 space-y-3.5">
            {register && <div className="grid gap-4 sm:grid-cols-2">
              <label className={label}>First name<input required maxLength={100} value={firstName} onChange={e => setFirstName(e.target.value)} className={`${field} font-normal normal-case tracking-normal`} autoComplete="given-name" placeholder="Ada" /></label>
              <label className={label}>Last name<input required maxLength={100} value={lastName} onChange={e => setLastName(e.target.value)} className={`${field} font-normal normal-case tracking-normal`} autoComplete="family-name" placeholder="Lovelace" /></label>
            </div>}
            {register && !first && <label className={label}>Invitation token<input required value={invite} onChange={e => setInvite(e.target.value.trim())} className={`${field} font-normal normal-case tracking-normal`} autoComplete="off" placeholder="Paste the token from your invitation link" /></label>}
            <label className={label}>Email<input required type="email" value={email} onChange={e => setEmail(e.target.value)} className={`${field} font-normal normal-case tracking-normal`} autoComplete="email" placeholder="you@company.com" /></label>
            <PasswordField key={register ? "register" : "login"} label="Password" required minLength={register ? 12 : undefined} value={password} onChange={e => setPassword(e.target.value)} autoComplete={register ? "new-password" : "current-password"} placeholder={register ? "At least 12 characters" : "Enter your password"} className={field.replace("mt-1.5 ", "")} />
            {!register && <p className="-mt-2 text-right text-sm"><Link href="/forgot-password" className="font-semibold text-primary hover:underline">Forgot password?</Link></p>}
            {error && <p ref={alertRef} tabIndex={-1} role="alert" className="rounded-lg bg-destructive/10 p-3 text-sm text-destructive outline-none">{error}</p>}
            <button disabled={busy || !status} className={primaryButton}>{busy ? "Please wait…" : register ? "Create account" : "Sign in"}</button>
          </form>
          {!first && !invite && <button type="button" onClick={() => setRegister(!register)} className="mt-3 block w-full text-center text-sm text-primary hover:underline">{register ? "Return to sign in" : "Have an invitation?"}</button>}
        </>}
        <p className="mt-4 text-center text-xs text-muted-foreground">Tally never stores prompts or responses.</p>
      </div>
      <div className="mt-4"><ResourceLinks inline /></div>
    </main>
  </div>;
}
