import * as React from "react";
import Image, { type StaticImageData } from "next/image";
import {
  Boxes,
  Cpu,
  Globe,
  Network,
  Server,
  Shield,
  Sparkles,
} from "lucide-react";
import { cn } from "@/lib/utils";

// Static imports bundle the same brand assets in standalone Tally and embedded hosts.
import cloudflareLogo from "../public/logos/cloudflare.png";
import awsLogo from "../public/logos/aws-bedrock.png";
import azureLogo from "../public/logos/azure-foundry.png";
import gcpLogo from "../public/logos/google-vertex.png";
import kubernetesLogo from "../public/logos/kubernetes.svg";
import palo_altoLogo from "../public/logos/palo-alto.png";
import zscalerLogo from "../public/logos/zscaler.png";
import litellmLogo from "../public/logos/litellm.png";
import nextdnsLogo from "../public/logos/nextdns.png";
import tallyLogo from "../public/tally.png";
import rapid7Logo from "../public/logos/rapid7.png";
import netskopeLogo from "../public/logos/netskope.webp";
import crowdstrikeLogo from "../public/logos/crowdstrike.svg";
import cato_networksLogo from "../public/logos/cato-networks.png";
import servicenowLogo from "../public/logos/servicenow-wordmark.png";
import n8nLogo from "../public/logos/n8n.png";
import microsoftLogo from "../public/logos/microsoft.png";
import copilotLogo from "../public/logos/copilot.png";
import langgraphLogo from "../public/logos/langgraph.png";
import difyLogo from "../public/logos/dify.png";
import openaiLogo from "../public/logos/openai.svg";
import geminiLogo from "../public/logos/gemini.svg";
import githubCopilotLogo from "../public/logos/github-copilot.svg";
import deepseekLogo from "../public/logos/deepseek.svg";
import anthropicLogo from "../public/logos/anthropic.png";
import metaLogo from "../public/logos/meta.png";
import ollamaLogo from "../public/logos/ollama.png";
import iruLogo from "../public/logos/iru.png";
import addigyLogo from "../public/logos/addigy.svg";
import intuneLogo from "../public/logos/intune.svg";
import jamfLogo from "../public/logos/jamf.svg";
import oktaLogo from "../public/logos/okta.svg";
import kongLogo from "../public/logos/kong.svg";
import dockerLogo from "../public/logos/docker.svg";
import mcpxLogo from "../public/logos/mcp.svg";
import teamsLogo from "../public/logos/teams.svg";
import entraLogo from "../public/logos/entra.svg";
import google_workspaceLogo from "../public/logos/google-workspace.svg";

export type VendorType =
  | "iru"
  | "addigy"
  | "intune"
  | "jamf"
  | "cloudflare"
  | "aws"
  | "azure"
  | "gcp"
  | "openai"
  | "gemini"
  | "github_copilot"
  | "deepseek"
  | "anthropic"
  | "meta"
  | "kubernetes"
  | "nextdns"
  | "zscaler"
  | "palo_alto"
  | "litellm"
  | "rapid7"
  | "netskope"
  | "crowdstrike"
  | "ollama"
  | "tally"
  | "cato_networks"
  | "microsoft"
  | "copilot"
  | "servicenow"
  | "n8n"
  | "langgraph"
  | "dify"
  | "okta"
  | "kong"
  | "docker"
  | "mcpx"
  | "teams"
  | "entra"
  | "google_workspace"
  | "dns"
  | "proxy"
  | "saas"
  | "other";

export const vendorImageMap: Partial<Record<VendorType, StaticImageData>> = {
  iru: iruLogo,
  addigy: addigyLogo,
  intune: intuneLogo,
  jamf: jamfLogo,
  cloudflare: cloudflareLogo,
  aws: awsLogo,
  azure: azureLogo,
  gcp: gcpLogo,
  kubernetes: kubernetesLogo,
  palo_alto: palo_altoLogo,
  zscaler: zscalerLogo,
  litellm: litellmLogo,
  nextdns: nextdnsLogo,
  tally: tallyLogo,
  rapid7: rapid7Logo,
  netskope: netskopeLogo,
  crowdstrike: crowdstrikeLogo,
  cato_networks: cato_networksLogo,
  servicenow: servicenowLogo,
  n8n: n8nLogo,
  microsoft: microsoftLogo,
  copilot: copilotLogo,
  langgraph: langgraphLogo,
  dify: difyLogo,
  openai: openaiLogo,
  gemini: geminiLogo,
  github_copilot: githubCopilotLogo,
  deepseek: deepseekLogo,
  anthropic: anthropicLogo,
  meta: metaLogo,
  ollama: ollamaLogo,
  okta: oktaLogo,
  kong: kongLogo,
  docker: dockerLogo,
  mcpx: mcpxLogo,
  teams: teamsLogo,
  entra: entraLogo,
  google_workspace: google_workspaceLogo,
};

export function getVendorFromIdentifier(id: string): VendorType {
  const lower = (id || "").toLowerCase();
  // Match inventory providers before broader Microsoft/Azure and model aliases.
  if (lower === "okta" || lower.startsWith("okta_")) return "okta";
  if (lower === "kong" || lower.startsWith("kong_")) return "kong";
  if (lower === "docker" || lower.startsWith("docker_")) return "docker";
  if (lower === "mcpx") return "mcpx";
  if (lower === "teams") return "teams";
  if (lower === "entra") return "entra";
  if (lower === "google_workspace") return "google_workspace";
  if (lower === "dns") return "dns";
  if (lower === "proxy") return "proxy";
  if (lower === "saas") return "saas";
  if (/^(?:iru|kandji)(?:$|[_ -])/.test(lower)) return "iru";
  if (/^addigy(?:$|[_ -])/.test(lower)) return "addigy";
  if (/^(?:microsoft[_ -])?intune(?:$|[_ -])/.test(lower)) return "intune";
  if (/^jamf(?:$|[_ -])/.test(lower)) return "jamf";
  if (lower.includes("rapid7")) return "rapid7";
  if (lower.includes("netskope")) return "netskope";
  if (lower.includes("servicenow")) return "servicenow";
  if (lower.includes("n8n")) return "n8n";
  if (lower.includes("langgraph") || lower.includes("langsmith")) return "langgraph";
  if (lower.includes("dify")) return "dify";
  if (lower.includes("github") && lower.includes("copilot")) return "github_copilot";
  if (lower.includes("copilot")) return "copilot";
  if (lower.includes("gemini") || ["google ai", "google_ai", "provider.google"].includes(lower)) return "gemini";
  if (lower.includes("deepseek")) return "deepseek";
  if (lower.includes("defender") || lower === "microsoft") return "microsoft";
  if (lower.includes("ollama")) return "ollama";
  if (
    lower.includes("cloudflare") ||
    lower.includes("workers-ai") ||
    lower.includes("cf/") ||
    lower.includes("ai_gateway") ||
    lower.includes("zt_gateway") ||
    lower.includes("casb")
  )
    return "cloudflare";
  if (
    lower.includes("aws") ||
    lower.includes("bedrock") ||
    lower.includes("sagemaker") ||
    (lower.includes("cloud_flow") && lower.includes("aws"))
  )
    return "aws";
  if (
    lower.includes("azure") ||
    lower.includes("foundry") ||
    lower.includes("microsoft") ||
    (lower.includes("cloud_flow") && lower.includes("azure"))
  )
    return "azure";
  if (
    lower.includes("gcp") ||
    lower.includes("vertex") ||
    lower.includes("google") ||
    lower.includes("gemma") ||
    (lower.includes("cloud_flow") && lower.includes("gcp"))
  )
    return "gcp";
  if (lower.includes("openai") || lower.includes("gpt")) return "openai";
  if (lower.includes("anthropic") || lower.includes("claude")) return "anthropic";
  if (lower.includes("meta") || lower.includes("llama")) return "meta";
  if (
    lower.includes("kubernetes") ||
    lower.includes("k8s") ||
    lower.includes("k3s") ||
    lower.includes("kube")
  )
    return "kubernetes";
  if (lower.includes("nextdns")) return "nextdns";
  if (lower.includes("zscaler") || lower.includes("zscalar")) return "zscaler";
  if (
    lower.includes("palo_alto") ||
    lower.includes("palo-alto") ||
    lower.includes("paloalto") ||
    lower.includes("strata") ||
    lower.includes("pan_")
  )
    return "palo_alto";
  if (lower.includes("litellm")) return "litellm";
  if (lower.includes("crowdstrike") || lower.includes("falcon") || lower.includes("edr")) return "crowdstrike";
  if (lower.includes("ollama")) return "ollama";
  if (lower.includes("tally")) return "tally";
  if (lower.includes("cato_networks") || lower.includes("cato-networks") || lower.includes("cato")) return "cato_networks";
  return "other";
}

export function VendorBadge({
  vendor,
  name,
  className,
}: {
  vendor: VendorType;
  name?: string;
  className?: string;
}) {
  const meta = vendorMetadata[vendor] || vendorMetadata.other;
  return (
    <div className={cn("inline-flex items-center gap-1.5", className)}>
      <VendorIcon vendor={vendor} className="size-4 shrink-0" />
      <span className="text-xs font-semibold">{name !== undefined ? name : meta.label}</span>
    </div>
  );
}

export function VendorIcon({
  vendor,
  className,
}: {
  vendor: VendorType;
  className?: string;
}) {
  const imageSrc = vendorImageMap[vendor];

  if (imageSrc) {
    return (
      <Image
        src={imageSrc}
        alt={vendorMetadata[vendor].label}
        width={16}
        height={16}
        className={cn("size-4 object-contain shrink-0 rounded-xs dark:bg-white/95 dark:p-0.5", className, vendor === "servicenow" && "w-10")}
        loading="lazy"
        unoptimized
      />
    );
  }

  switch (vendor) {
    case "dns":
    case "proxy":
    case "saas": {
      const Glyph = vendor === "dns" ? Globe : vendor === "proxy" ? Network : Boxes;
      return <div className={cn("grid size-4 place-items-center rounded bg-muted text-muted-foreground", className)}><Glyph className="size-3.5" strokeWidth={2} /></div>;
    }
    case "openai":
      return (
        <div
          className={cn(
            "grid size-4 place-items-center rounded bg-[#10A37F]/15 text-[#10A37F]",
            className
          )}
        >
          <Cpu className="size-3" strokeWidth={2.5} />
        </div>
      );
    case "anthropic":
      return (
        <div
          className={cn(
            "grid size-4 place-items-center rounded bg-[#D97706]/15 text-[#D97706]",
            className
          )}
        >
          <Sparkles className="size-3" strokeWidth={2.5} />
        </div>
      );
    case "meta":
      return (
        <div
          className={cn(
            "grid size-4 place-items-center rounded bg-[#0668E1]/15 text-[#0668E1]",
            className
          )}
        >
          <Cpu className="size-3" strokeWidth={2.5} />
        </div>
      );
    case "nextdns":
      return (
        <div
          className={cn(
            "grid size-4 place-items-center rounded bg-emerald-500/15 text-emerald-600",
            className
          )}
        >
          <Globe className="size-3" strokeWidth={2.5} />
        </div>
      );
    case "litellm":
      return (
        <div
          className={cn(
            "grid size-4 place-items-center rounded bg-[#8B5CF6]/15 text-[#8B5CF6]",
            className
          )}
        >
          <Network className="size-3" strokeWidth={2.5} />
        </div>
      );
    case "rapid7":
    case "netskope":
    case "crowdstrike":
      return (
        <div
          className={cn(
            "grid size-4 place-items-center rounded bg-red-500/15 text-red-600 dark:text-red-400",
            className
          )}
        >
          <Shield className="size-3" strokeWidth={2.5} />
        </div>
      );
    case "ollama":
      return (
        <div
          className={cn(
            "grid size-4 place-items-center rounded bg-slate-500/15 text-slate-600 dark:text-slate-300",
            className
          )}
        >
          <Server className="size-3" strokeWidth={2.5} />
        </div>
      );
    case "tally":
      return (
        <div
          className={cn(
            "grid size-4 place-items-center rounded bg-primary/15 text-primary",
            className
          )}
        >
          <Sparkles className="size-3" strokeWidth={2.5} />
        </div>
      );
    default:
      return (
        <div
          className={cn(
            "grid size-4 place-items-center rounded bg-muted text-muted-foreground",
            className
          )}
        >
          <Cpu className="size-3" strokeWidth={2.5} />
        </div>
      );
  }
}

export const vendorMetadata: Record<
  VendorType,
  { label: string; tone: string; description: string }
> = {
  okta: { label: "Okta", tone: "#007DC1", description: "Identity provider application discovery" },
  kong: { label: "Kong", tone: "#003459", description: "MCP gateway audit logs" },
  docker: { label: "Docker", tone: "#1D63ED", description: "MCP server inventory" },
  mcpx: { label: "MCPX", tone: "#1F2937", description: "MCP gateway audit logs" },
  teams: { label: "Microsoft Teams", tone: "#5059C9", description: "Teams app inventory" },
  entra: { label: "Microsoft Entra", tone: "#0078D4", description: "OAuth app discovery" },
  google_workspace: { label: "Google Workspace", tone: "#4285F4", description: "OAuth app discovery" },
  dns: { label: "DNS logs", tone: "#0E7490", description: "Resolver metadata" },
  proxy: { label: "Proxy logs", tone: "#4F46E5", description: "Proxy metadata" },
  saas: { label: "SaaS inventory", tone: "#7C3AED", description: "SaaS application metadata" },
  iru: { label: "Iru", tone: "#171717", description: "Device and user inventory" },
  addigy: { label: "Addigy", tone: "#2BB7C8", description: "Apple device and user inventory" },
  intune: { label: "Microsoft Intune", tone: "#0078D4", description: "Managed device and user inventory" },
  jamf: { label: "Jamf", tone: "#056AE6", description: "Jamf Platform device and user inventory" },
  cloudflare: {
    label: "Cloudflare",
    tone: "#F38020",
    description: "AI Gateway, Workers AI, Zero Trust & CASB",
  },
  aws: {
    label: "Amazon Web Services",
    tone: "#FF9900",
    description: "Amazon Bedrock & SageMaker deployments",
  },
  azure: {
    label: "Microsoft Azure",
    tone: "#0078D4",
    description: "Azure OpenAI & Microsoft Foundry models",
  },
  gcp: {
    label: "Google Cloud",
    tone: "#4285F4",
    description: "Google Vertex AI & Gemini model garden",
  },
  openai: {
    label: "OpenAI",
    tone: "#10A37F",
    description: "Direct API endpoints and enterprise accounts",
  },
  gemini: { label: "Google Gemini", tone: "#8E75B2", description: "Gemini and Google AI Studio" },
  github_copilot: { label: "GitHub Copilot", tone: "#24292F", description: "GitHub coding assistants" },
  deepseek: { label: "DeepSeek", tone: "#4D6BFE", description: "DeepSeek models and API" },
  anthropic: {
    label: "Anthropic",
    tone: "#D97706",
    description: "Claude API and developer models",
  },
  meta: {
    label: "Meta AI",
    tone: "#0668E1",
    description: "Llama open model family & runtimes",
  },
  kubernetes: {
    label: "Kubernetes",
    tone: "#326CE5",
    description: "Cluster workloads, pods & self-hosted LLMs",
  },
  nextdns: {
    label: "NextDNS",
    tone: "#10B981",
    description: "DNS resolution & domain queries",
  },
  zscaler: {
    label: "Zscaler",
    tone: "#2563EB",
    description: "Zero Trust Exchange Secure Web Gateway",
  },
  palo_alto: {
    label: "Palo Alto Networks",
    tone: "#DC2626",
    description: "Strata Next-Gen Firewall & DNS Security",
  },
  litellm: {
    label: "LiteLLM Proxy",
    tone: "#8B5CF6",
    description: "Self-hosted AI gateway & proxy router",
  },
  rapid7: { label: "Rapid7", tone: "#E85E26", description: "InsightIDR DNS telemetry" },
  netskope: { label: "Netskope", tone: "#00A6A6", description: "Secure web and cloud application activity" },
  crowdstrike: {
    label: "CrowdStrike",
    tone: "#E01F26",
    description: "Falcon EDR endpoint DNS telemetry",
  },
  ollama: {
    label: "Ollama",
    tone: "#64748B",
    description: "Local endpoint runtimes & workstation models",
  },
  tally: {
    label: "Gödel Tally",
    tone: "#674AF4",
    description: "Gödel Tally AI discovery and governance",
  },
  cato_networks: {
    label: "Cato Networks",
    tone: "#0072C6",
    description: "Cato SASE Cloud Secure Access",
  },
  microsoft: { label: "Microsoft", tone: "#0078D4", description: "Microsoft Defender endpoint telemetry" },
  copilot: { label: "Microsoft Copilot Studio", tone: "#674AF4", description: "Managed Copilot agents" },
  servicenow: { label: "ServiceNow", tone: "#62D84E", description: "AI Agent Studio inventory" },
  n8n: { label: "n8n", tone: "#EA4B71", description: "AI workflows and agent nodes" },
  langgraph: { label: "LangSmith / LangGraph", tone: "#1C3C3C", description: "Assistants and agent graphs" },
  dify: { label: "Dify", tone: "#1C64F2", description: "AI agent and workflow applications" },
  other: {
    label: "Generic AI",
    tone: "#6B7280",
    description: "Unclassified AI service or model endpoint",
  },
};
