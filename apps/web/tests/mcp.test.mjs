import assert from "node:assert/strict";
import test from "node:test";
import { sourceModule } from "./source-module.mjs";
const { eventStatus, eventActivity, authorizationReason } = sourceModule("lib/event-stream.ts");
const { mcpEvidenceLabel } = sourceModule("lib/mcp.ts");
const event = { observation_id: "mcp-call", observed_at: "2026-10-26T10:00:00Z", received_at: "2026-10-26T10:00:01Z", kind: "agent_activity", connector: { instance_id: "proxy", connector_type: "kong_mcp_audit_v1" }, actor: { request_client: { name: "cursor" } }, mcp: { server_key: "mcp.context7", server_name: "Context7", evidence: "tool_call", method: "tools/call", tool_name: "query-docs" } };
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
