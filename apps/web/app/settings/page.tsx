"use client";
import { DataRemoval } from "@/components/data-removal";
import { DirectorySettings, loadDirectoryView } from "@/components/directory-settings";
import { EmailSettings, loadEmailView } from "@/components/email-settings";
import { PageData } from "@/components/page-data";
import { getDataInventory } from "@/lib/tally";
import { authFetch } from "@/lib/session";
async function load() {
  const response = await authFetch("me", { cache: "no-store", signal: AbortSignal.timeout(5000) });
  if (!response.ok) return null;
  const body = await response.json() as { user?: { role?: string } };
  if (body.user?.role !== "admin") return { admin: false, inventory: null, directory: null, email: null };
  // Everything the three cards show loads before any of them renders, so none changes size
  // (and pushes the others) after it appears.
  const [inventory, directory, email] = await Promise.all([getDataInventory(), loadDirectoryView(), loadEmailView()]);
  return inventory ? { admin: true, inventory, directory, email } : null;
}
export default function SettingsPage() {
  return <PageData load={load}>{data => data.admin ? <div className="space-y-6"><DirectorySettings initial={data.directory} /><EmailSettings initial={data.email} /><DataRemoval initialInventory={data.inventory} /></div>
    : <p role="alert" className="rounded-xl border border-border bg-card p-5 text-sm text-muted-foreground">Administrator access is required to view Tally settings.</p>}</PageData>;
}
