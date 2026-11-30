import { setRegistrySanction, tallyFetch } from "./tally";
import { saveMcpDecision } from "./mcp";
import { estateRecordIds, type EstateRecord, type EstateReviewAction } from "./estate";

/** Routes a decision to the authority that owns it: MCP registry, provider/model registry, or an estate review. */
export async function reviewEstateRecord(record: EstateRecord, action: EstateReviewAction) {
  if (record.detail.mcp_server_key && ["mcp_server", "mcp_tool"].includes(record.detail.kind) && ["sanction", "unsanction", "clear_sanction"].includes(action)) {
    await saveMcpDecision([record.detail.mcp_server_key], action === "clear_sanction" ? null : action === "sanction", record.detail.kind === "mcp_tool" ? record.detail.mcp_tool_name : undefined);
  } else if (record.registry_id && (action === "sanction" || action === "unsanction")) {
    const result = await setRegistrySanction(record.detail.kind === "model" ? "model" : "provider", [record.registry_id], action === "sanction");
    if (!result.ok) throw new Error(result.error);
  } else {
    const ids = action === "flag" || action === "clear_flag" ? estateRecordIds(record) : [record.id];
    for (const id of ids) {
      const result = await tallyFetch("/registry/estate-reviews", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ entity_id: id, action }) });
      if (!result.ok) throw new Error(result.status === 403 ? "Your role cannot update AI review decisions." : "Could not save the review decision.");
    }
  }
}
