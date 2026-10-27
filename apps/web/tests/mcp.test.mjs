import assert from "node:assert/strict";
import test from "node:test";
import { sourceModule } from "./source-module.mjs";
const { agentPaths, isConfiguration, searchAgentPaths } = sourceModule("lib/agent-estate.ts");
const { eventStatus, eventActivity, authorizationReason } = sourceModule("lib/event-stream.ts");
const { mcpEvidenceLabel } = sourceModule("lib/mcp.ts");
const event = { observation_id: "mcp-call", observed_at: "2026-10-26T10:00:00Z", received_at: "2026-10-26T10:00:01Z", kind: "agent_activity", connector: { instance_id: "proxy", connector_type: "kong_mcp_audit_v1" }, actor: { request_client: { name: "cursor" } }, mcp: { server_key: "mcp.context7", server_name: "Context7", evidence: "tool_call", method: "tools/call", tool_name: "query-docs" } };
test("MCP canvas preserves exact server/tool evidence without inventing a person or agent", () => {
 const [path] = agentPaths({ items: [event], findings: [], sources: [] });
 assert.deepEqual(path.nodes.filter(n => ["mcp", "tool"].includes(n.kind)).map(n => n.label), ["Context7", "query-docs"]);
 assert.equal(path.nodes.some(n => n.kind === "agent"), false);
 assert.equal(path.nodes.find(n => n.kind === "person").label, "Unknown person");
 assert.equal(searchAgentPaths([path], "query-docs").length, 1);
 assert.equal(isConfiguration(path), false);
 const [config] = agentPaths({ items: [{ ...event, mcp: { ...event.mcp, evidence: "configuration" } }], findings: [], sources: [] });
 assert.equal(isConfiguration(config), true);
});
test("MCP uses the backend's effective override instead of unrelated model findings", () => {
 const row = { event, connector: "Kong", findings: [{ status: "unsanctioned" }] };
 assert.equal(eventStatus(row), "authorization_queue");
 assert.equal(eventStatus({ ...row, mcp: { sanctioned: true, decision_source: "tool_override" } }), "sanctioned");
 assert.equal(eventStatus({ ...row, mcp: { sanctioned: false, decision_source: "server" } }), "unsanctioned");
 assert.match(authorizationReason({ ...row, mcp: { sanctioned: true, decision_source: "tool_override" } }), /tool override/);
 assert.equal(eventActivity(row), "MCP tool call");
 assert.match(mcpEvidenceLabel("catalog_contact"), /unconfirmed/);
 assert.match(mcpEvidenceLabel("tool_denied"), /execution unproven/);
});
