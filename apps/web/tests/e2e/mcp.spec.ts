import { expect, test, type Page } from "@playwright/test";
import { inventoryDetail, inventoryGraph, inventoryPage } from "../fixtures/ai-inventory";
import type { McpDecision, McpRegistry } from "../../lib/mcp";

async function setup(page: Page, role = "admin") {
  if (!process.env.TALLY_E2E_STORAGE_STATE) await page.context().addCookies([{ name: "tally_session", value: "mcp-test", url: test.info().project.use.baseURL! }]);
  const changes: unknown[] = [];
  const rules: Record<string, Record<string, boolean>> = {};
  const decision = (key: string, tool: string | null): McpDecision => ({ server_key: key, server_name: "Context7", tool_name: tool, server_sanctioned: rules[key]?.[""] ?? null, tool_override: tool ? rules[key]?.[tool] ?? null : null, sanctioned: (tool ? rules[key]?.[tool] : undefined) ?? rules[key]?.[""] ?? null, decision_source: tool && rules[key]?.[tool] !== undefined ? "tool_override" : rules[key]?.[""] !== undefined ? "server" : "authorization_queue" });
  const catalog = (id: string, name: string) => ({ id, name, source_url: "https://github.com/docker/mcp-registry", docker_pulls: 100, popularity_rank: 1, images: [`mcp/${name.toLowerCase()}`], endpoints: [] });
  function registry(): McpRegistry {
    return { catalog_version: "2026-10-27", source_url: "https://desktop.docker.com/mcp/catalog/v3/catalog.yaml", popularity_basis: "Top 100 packaged servers by Docker pulls plus published remote endpoints.", truncated: false, items: [
      { server_key: "mcp.context7", name: "Context7", observed: true, last_seen: 1793008800000, evidence: ["tool_call"], catalog: catalog("mcp.context7", "Context7"), decision: decision("mcp.context7", null), tools: [{ name: "query-docs", last_seen: 1793008800000, evidence: "tool_call", decision: decision("mcp.context7", "query-docs") }] },
      { server_key: "mcp.playwright", name: "Playwright", observed: false, last_seen: null, evidence: [], catalog: catalog("mcp.playwright", "Playwright"), tools: [], decision: decision("mcp.playwright", null) },
    ] };
  }
  await page.route("**/api/v1/auth/**", route => route.fulfill({ json: { user: { id: role, role, email: `${role}@example.test` } } }));
  await page.route("**/api/v1/tally/registry/providers", route => route.fulfill({ json: [] }));
  await page.route("**/api/v1/tally/registry/models", route => route.fulfill({ json: [] }));
  await page.route("**/api/v1/tally/registry/provider-domains", route => route.fulfill({ json: {} }));
  await page.route("**/api/v1/tally/registry/mcp", route => route.fulfill({ json: registry() }));
  await page.route("**/api/v1/tally/registry/mcp/sanctions", route => {
    const body = route.request().postDataJSON(); changes.push(body);
    for (const key of body.server_keys) { rules[key] ??= {}; if (body.sanctioned === null) delete rules[key][body.tool_name ?? ""]; else rules[key][body.tool_name ?? ""] = body.sanctioned; }
    return route.fulfill({ json: { affected: body.server_keys.length, saved: true } });
  });
  await page.route("**/api/v1/tally/event-stream?**", route => {
    const value = decision("mcp.context7", "query-docs");
    const status = value.sanctioned === null ? "authorization_queue" : value.sanctioned ? "sanctioned" : "unsanctioned";
    const wanted = new URL(route.request().url()).searchParams.get("status");
    const items = !wanted || wanted === "all" || wanted === status ? [{ observation_id: "mcp-event", observed_at: "2026-10-26T10:00:00Z", received_at: "2026-10-26T10:00:01Z", kind: "agent_activity", connector: { instance_id: "kong", connector_type: "kong_mcp_audit_v1" }, actor: { hostname: "workstation", request_client: { name: "cursor" } }, mcp: { server_key: "mcp.context7", server_name: "Context7", tool_name: "query-docs", method: "tools/call", evidence: "tool_call" } }] : [];
    return route.fulfill({ json: { items, findings: [], sources: [{ connector_id: "kong", label: "Kong MCP" }], identities: {}, mcp_decisions: { "mcp-event": value }, total: items.length, page: 1, total_pages: 1, page_size: 100, snapshot: Date.now() } });
  });
  await page.route("**/api/v1/tally/connectors", route => route.fulfill({ json: { items: [], jobs: [] } }));
  await page.route("**/api/v1/tally/ai-inventory**", route => {
    const url = new URL(route.request().url());
    if (url.pathname.endsWith("/graph")) return route.fulfill({ json: inventoryGraph(url.searchParams) });
    if (url.pathname.endsWith("/ai-inventory")) return route.fulfill({ json: inventoryPage(url.searchParams) });
    return route.fulfill({ json: inventoryDetail(decodeURIComponent(url.pathname.split("/").pop()!)) });
  });
  return changes;
}

test("MCP registry supports server decisions, tool overrides and clearing inheritance", async ({ page }) => {
  const changes = await setup(page);
  await page.goto("/registry?tab=mcp");
  await expect(page.getByRole("tab", { name: "MCP", exact: true })).toHaveAttribute("data-state", "active");
  const registry = page.getByLabel("MCP registry", { exact: true });
  await expect(registry.getByText("Catalog only · not discovered", { exact: true })).toBeVisible();
  expect(await registry.getByRole("table").evaluate(table => table.scrollWidth <= table.parentElement!.clientWidth)).toBe(true);
  await registry.getByRole("radio", { name: "Sanction Context7", exact: true }).click();
  await expect(registry.getByRole("radio", { name: "Sanction Context7", exact: true })).toBeChecked();
  await expect(registry.getByRole("status").filter({ hasText: "MCP decision saved" })).toBeVisible();
  expect(changes[0]).toEqual({ server_keys: ["mcp.context7"], tool_name: null, sanctioned: true });
  await registry.getByRole("button", { name: "MCP servers", exact: true }).click();
  await page.getByRole("button", { name: "Reported tools", exact: true }).click();
  await expect(registry.getByText("Inherited from server", { exact: true })).toBeVisible();
  const toolSwitch = registry.getByRole("radio", { name: "Sanction Context7 / query-docs", exact: true });
  await expect(toolSwitch).toBeChecked();
  await registry.getByRole("radio", { name: "Unsanction Context7 / query-docs", exact: true }).click();
  await expect(toolSwitch).not.toBeChecked();
  await expect(registry.getByText("Tool override", { exact: true })).toBeVisible();
  await registry.getByRole("button", { name: "Inherit server decision for Context7 / query-docs", exact: true }).click();
  await expect(registry.getByText("Inherited from server", { exact: true })).toBeVisible();
  expect(changes[2]).toEqual({ server_keys: ["mcp.context7"], tool_name: "query-docs", sanctioned: null });
  await expect(toolSwitch).toBeChecked();
  await expect(registry.getByRole("button", { name: "Inherit server decision for Context7 / query-docs", exact: true })).toHaveCount(0);
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(registry.getByText("query-docs", { exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});


test("MCP bulk decisions and shared filters keep server and tool inheritance consistent", async ({ page }) => {
  const changes = await setup(page);
  await page.goto("/registry?tab=mcp");
  const registry = page.getByLabel("MCP registry", { exact: true });
  await registry.getByRole("checkbox", { name: "Select all rows on this page" }).check();
  await expect(registry.getByText("2 servers selected", { exact: true })).toBeVisible();
  await registry.getByRole("button", { name: "Unsanction selected", exact: true }).click();
  await expect(registry.getByRole("status").filter({ hasText: "MCP decision saved" })).toBeVisible();
  expect(changes[0]).toEqual({ server_keys: ["mcp.context7", "mcp.playwright"], tool_name: null, sanctioned: false });
  await expect(registry.getByRole("radio", { name: /^Sanction /, checked: true })).toHaveCount(0);
  await registry.getByRole("button", { name: "All sanction statuses", exact: true }).click();
  await page.getByRole("button", { name: "Unsanctioned", exact: true }).click();
  await expect(registry.getByRole("radiogroup")).toHaveCount(2);
  await registry.getByRole("button", { name: "MCP servers", exact: true }).click();
  await page.getByRole("button", { name: "Reported tools", exact: true }).click();
  const toolSwitch = registry.getByRole("radio", { name: "Sanction Context7 / query-docs", exact: true });
  await expect(toolSwitch).not.toBeChecked();
  await toolSwitch.click();
  await expect(registry.getByRole("radiogroup")).toHaveCount(0);
  await registry.getByRole("button", { name: "Reset", exact: true }).click();
  await registry.getByRole("radio", { name: "Return Context7 to the authorization queue", exact: true }).click();
  await expect(registry.getByRole("row").filter({ has: page.getByRole("radio", { name: "Sanction Context7", exact: true }) }).getByText("Authorization Queue", { exact: true })).toBeVisible();
  await registry.getByRole("checkbox", { name: "Discovered only", exact: true }).check();
  await expect(registry.getByRole("radiogroup")).toHaveCount(1);
  await registry.getByRole("button", { name: "MCP servers", exact: true }).click();
  await page.getByRole("button", { name: "Reported tools", exact: true }).click();
  await expect(toolSwitch).toBeChecked();
  await expect(registry.getByText("Tool override", { exact: true })).toBeVisible();
  expect(changes[1]).toEqual({ server_keys: ["mcp.context7"], tool_name: "query-docs", sanctioned: true });
  expect(changes[2]).toEqual({ server_keys: ["mcp.context7"], tool_name: null, sanctioned: null });
});

test("MCP is readable by members and decision controls stay admin-only", async ({ page }) => {
  const changes = await setup(page, "member");
  await page.goto("/registry?tab=mcp");
  await expect(page.getByText("Catalog only · not discovered", { exact: true })).toBeVisible();
  await expect(page.getByLabel("MCP registry", { exact: true }).getByRole("radiogroup")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Clear decision for|Inherit server decision for/ })).toHaveCount(0);
  expect(changes).toEqual([]);
});

test("MCP servers appear in the inventory and map and can be reviewed in Authorization Queue", async ({ page }) => {
  const changes = await setup(page);
  await page.goto("/?layout=list");
  const row = page.getByRole("region", { name: "AI inventory", exact: true }).locator('[data-inventory-key="context7"]');
  await expect(row).toContainText("MCP · LAP-042");
  await expect(row).toContainText("Configured; execution not established");
  await page.getByRole("button", { name: "Map", exact: true }).click();
  const map = page.getByRole("region", { name: "AI estate map", exact: true });
  await map.getByRole("button", { name: "Expand all branches" }).click();
  await expect(map.getByRole("button", { name: /^Context7\. Configured/ })).toBeVisible();
  await page.goto("/?view=authorization#findings");
  await page.getByRole("button", { name: "View event mcp-event", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("MCP server & tool", { exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: "Sanction MCP server", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(changes[0]).toEqual({ server_keys: ["mcp.context7"], tool_name: null, sanctioned: true });
  await page.locator("#findings").getByRole("button", { name: "All", exact: true }).click();
  await expect(page.locator("#findings").getByText("Sanctioned", { exact: true })).not.toHaveCount(0);
});


test("Connectors offers the four passive MCP intake options", async ({ page }) => {
  await setup(page); await page.goto("/connectors");
  await page.getByRole("tab", { name: /MCP servers & gateways/ }).click();
  for (const name of ["Cloudflare MCP Portal logs", "Kong MCP audit logs", "MCPX audit logs", "Docker MCP inventory"]) await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
  await expect(page.getByText("Native Scanner", { exact: true })).toHaveCount(0);
});
