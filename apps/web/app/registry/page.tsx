"use client";
import { Plug } from "lucide-react";
import { McpRegistryWorkspace } from "@/components/mcp-registry";
import { Suspense } from "react";
import { useSearchParams } from "next/navigation";
import { RegistryWorkspace } from "@/components/registry-workspace";
import { PageData } from "@/components/page-data";
import { getProviderDomains, getRegistryModels, getRegistryProviders } from "@/lib/tally";
async function load() {
  const [providers, models, domains] = await Promise.all([getRegistryProviders(), getRegistryModels(), getProviderDomains()]);
  return providers && models && domains ? { providers, models, domains } : null;
}
function Registry() {
  const params = useSearchParams();
  return <PageData load={load}>{data => (
    <RegistryWorkspace
      initialProviders={data.providers}
      initialModels={data.models}
      providerDomains={data.domains}
      initialTab={params.get("tab") === "mcp" ? "mcp" : undefined}
      extensions={[{
        value: "mcp",
        label: <><Plug className="size-3.5" /> MCP</>,
        content: <McpRegistryWorkspace />,
      }]}
    />
  )}</PageData>;
}
export default function RegistryPage() { return <Suspense><Registry/></Suspense>; }
