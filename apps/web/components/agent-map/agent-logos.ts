import type { AgentNode } from "../../lib/agent-estate";
import { destinationLogo, serviceLogo } from "../../lib/service-logos";

export function agentLogo(node: AgentNode): string | undefined {
  if (node.kind === "destination") return destinationLogo(node.label);
  if (!["agent", "software", "mcp", "surface", "client", "process", "workload"].includes(node.kind)) return undefined;
  const direct = node.kind !== "workload" ? serviceLogo(node.label) : undefined;
  if (direct) return direct;
  if (!["agent", "workload"].includes(node.kind) || !node.paths.length) return undefined;
  // Custom agent/workload names use their explicit platform. Never borrow a destination brand,
  // a child agent's platform for its parent, or one vendor from conflicting source evidence.
  const candidates = node.paths.map(({ row: { event } }) => {
    if (node.kind === "agent" && event.agent?.name !== node.label) return undefined;
    return serviceLogo(event.agent?.platform) ?? serviceLogo(event.cloud?.provider_service)
      ?? serviceLogo(event.cloud?.provider) ?? serviceLogo(event.service?.vendor_application_id);
  });
  return candidates.every(value => value && value === candidates[0]) ? candidates[0] : undefined;
}
export const nodeColors = {saas_application: "#e0e7ff", saas_seat: "#e0e7ff", managed_agent_inventory: "#e0e7ff", identity_application: "#e0e7ff", oauth_token: "#e0e7ff", oauth_application: "#e0e7ff", oauth_grant: "#e0e7ff", organisation: "#6366f1", surface: "#059669", person: "#7057d9", identity: "#7057d9", device: "#64748b", workload: "#1687c8", agent: "#0c9b8e", software: "#7057d9", client: "#64748b", process: "#64748b", unknown: "#64748b", mcp: "#1687c8", tool: "#0c9b8e", destination: "#1687c8" };
