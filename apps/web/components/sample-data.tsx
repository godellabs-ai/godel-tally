"use client";
import { useEffect, useState } from "react";
import { ArrowRight, Boxes, Database, LoaderCircle, ShieldOff, Trash2, Users } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { FeatureCard } from "./feature-card";
import { addSampleData, getSampleData, removeSampleData, type SampleDataStatus } from "../lib/tally";
import { DataDeletionDialog } from "./data-deletion-dialog";

export function SampleData({ empty = false, revision = 0, onChanged }: { empty?: boolean; revision?: number; onChanged: () => void }) {
  const [status, setStatus] = useState<SampleDataStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [pending, setPending] = useState<"add" | "preview" | "remove" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState("");
  const [confirm, setConfirm] = useState<SampleDataStatus | null>(null);
  useEffect(() => {
    let cancelled = false;
    void getSampleData().then(data => { if (!cancelled) { setStatus(data); setLoading(false); } });
    return () => { cancelled = true; };
  }, [revision]);
  async function add() {
    setPending("add"); setError(null); setMessage("");
    const result = await addSampleData(); setPending(null);
    if (!result.ok) { setError(result.error); return; }
    setStatus(result.data); setMessage("Evaluation data added. Explore the overview, connectors, registry, and audit history."); onChanged();
  }
  async function preview() {
    setPending("preview"); setError(null);
    const next = await getSampleData(); setPending(null);
    if (!next) { setError("Could not preview evaluation data. Try again."); return; }
    setStatus(next);
    if (next.present) setConfirm(next);
  }
  async function remove() {
    setPending("remove"); setError(null);
    const result = await removeSampleData(); setPending(null);
    if (!result.ok) { setError(result.error); return; }
    setStatus(result.data); setConfirm(null); setMessage("Evaluation data removed. Your other data is preserved."); onChanged();
  }
  const actions = <>
    <Button size="sm" onClick={() => void add()} disabled={pending !== null || loading || status?.state === "removing"}>
      {pending === "add" ? <LoaderCircle className="size-3.5 animate-spin" /> : empty ? <ArrowRight className="size-3.5" /> : <Database className="size-3.5" />}
      {pending === "add" ? "Adding evaluation data…" : status?.present ? "Restore evaluation data" : "Add evaluation data"}
    </Button>
    {!empty && status?.present ? <Button size="sm" variant="destructive" onClick={() => void preview()} disabled={pending !== null}>
      {pending === "preview" ? <LoaderCircle className="size-3.5 animate-spin" /> : <Trash2 className="size-3.5" />}Remove evaluation data…</Button> : null}
  </>;
  const details = <>
    {status?.present ? <p className="text-xs font-medium">{status.connector_types.length} connector types · {status.categories.length} categories · {status.observation_kinds.length} event types
      {status.state !== "ready" ? " · Partially applied — finish adding or remove the evaluation data." : " · Installed"}</p> : null}
    {!loading && !status ? <p role="alert" className="text-sm text-destructive">Evaluation data status is unavailable. You can retry adding it safely.</p> : null}
    {error && !confirm ? <p role="alert" className="text-sm text-destructive">{error}</p> : null}
    {message ? <p role="status" className="text-sm text-emerald-700 dark:text-emerald-300">{message}</p> : null}
  </>;
  const dialog = confirm ? <DataDeletionDialog mode="sample" counts={confirm.counts} pending={pending === "remove"} error={error} onClose={() => { setConfirm(null); setError(null); }} onConfirm={() => void remove()} /> : null;

  if (empty) {
    return <FeatureCard icon={Database} title="Explore Tally with evaluation data"
      description="Real product names and realistic activity, generated for evaluation. Nothing is connected and nothing leaves this computer."
      points={[
        { icon: Boxes, text: "Providers and models such as OpenAI, Anthropic, Gemini, Amazon Bedrock and Ollama" },
        { icon: Users, text: "People, applications and workloads across every connector category" },
        { icon: ShieldOff, text: "No credentials, live connections or scans needed" },
        { icon: Trash2, text: "Remove it any time in Settings" },
      ]}
      actions={actions}>
      {details}{dialog}
    </FeatureCard>;
  }
  return <Card className="gap-0 p-0" aria-label="Evaluation data">
    <div className="flex flex-wrap items-center gap-x-4 gap-y-3 px-4 py-3">
      <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-primary/10 text-primary"><Database className="size-4.5" /></span>
      <div className="min-w-0 flex-1 basis-72">
        <h2 className="text-sm font-semibold">Explore Tally with evaluation data</h2>
        <p className="text-xs leading-relaxed text-muted-foreground">Real product names and realistic activity across OpenAI, Anthropic, Gemini, Amazon Bedrock, Ollama and more, generated for evaluation. No credentials, live connections or scans needed. Remove it any time in Settings.</p>
      </div>
      <div className="flex shrink-0 items-center gap-2">{actions}</div>
    </div>
    <div className="space-y-2 border-t border-border px-4 py-3 empty:hidden">{details}</div>
    {dialog}
  </Card>;
}
