import { tallyFetch } from "./tally";

export interface McpDecision {
  server_key: string; server_name: string; tool_name: string | null;
  sanctioned: boolean | null; server_sanctioned: boolean | null; tool_override: boolean | null;
  decision_source: "host_registry" | "tool_override" | "server" | "authorization_queue";
}
export interface McpTool { name: string; last_seen: number | null; evidence: string | null; decision: McpDecision }
export interface McpServer {
  server_key: string; name: string; observed: boolean; last_seen: number | null; evidence: string[];
  catalog: { id: string; name: string; source_url: string; docker_pulls: number; popularity_rank: number | null; images: string[]; endpoints: Array<{host: string; path: string}> } | null;
  tools: McpTool[]; decision: McpDecision;
}
export interface McpRegistry { items: McpServer[]; truncated: boolean; catalog_version: string; source_url: string; popularity_basis: string }
export async function saveMcpDecision(server_keys: string[], sanctioned: boolean | null, tool_name?: string | null) {
  const response = await tallyFetch("/registry/mcp/sanctions", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ server_keys, tool_name: tool_name ?? null, sanctioned }) });
  if (!response.ok) throw new Error(response.status === 403 ? "Only an admin can change MCP decisions." : "Could not save the MCP decision.");
}
export const mcpEvidenceLabel = (evidence?: string | null) => ({ catalog_contact: "Catalog contact · protocol unconfirmed", path_heuristic: "Path hint · protocol unconfirmed", configuration: "Configured · usage unproven", process_signature: "Process signature · tool usage unproven", protocol: "Protocol observed", tool_listed: "Tool advertised", tool_call: "Tool call observed", tool_denied: "Tool request denied · execution unproven" }[evidence ?? ""] ?? "Evidence not reported");
