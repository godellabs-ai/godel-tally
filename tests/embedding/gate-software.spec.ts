import { expect, test } from "@playwright/test";

// Run inside Gate's web workspace against its actual UI, with explicit API fixtures.
// The companion Rust test exercises real Gate HTTP handlers and PostgreSQL.
test("Gate displays Tally software lifecycle without sanction actions or usage", async ({ page }) => {
  const permissions = ["inventory:read", "ai_registry:write", "connectors:read"];
  const token = `fixture.${Buffer.from(JSON.stringify({ permissions, exp: 4102444800 })).toString("base64url")}.fixture`;
  await page.addInitScript(({ token }) => {
    localStorage.setItem("auth_token", token);
    localStorage.setItem("auth_user", JSON.stringify({ id: "fixture", email: "operator@example.test", roleName: "analyst", firstName: "Inventory", lastName: "Operator", isActive: true }));
  }, { token });
  const at = "2026-10-28T10:00:00Z";
  let state = "reported_installed";
  const software = {
    id: "software", record_type: "node", first_seen: Date.parse(at), last_seen: Date.parse(at), sanctioned: null,
    detail: { kind: "software", name: "Cursor", state: "reported_installed", hostname: "mdm-laptop", platform: null, confidence: "source_reported", basis: "MDM reports an installed application; execution is not implied", connector_id: "mdm", connector_type: "intune_inventory_v1", observation_id: "event", registry_entry_id: null, source: null, target: null,
      software: { key: "software-key", source_id: "app-1", name: "Cursor", version: "1.0", publisher: "Anysphere", bundle_id: null, signature_id: "cursor", signature_version: "2026-10-28.1", match_basis: "application_name", reported_at: null } },
  };
  await page.route("**/api/v1/**", route => {
    const path = new URL(route.request().url()).pathname;
    const json = path === "/api/v1/registration" ? { registered: true }
      : path === "/api/v1/tally/estate-map" ? { records: [{ ...software, software_context: { state, collection_status: "access_denied", last_attempt: at, last_complete: at, as_of: at } }], next_cursor: null, coverage: { scope: "MDM inventory", limits: [] } }
      : path === "/api/v1/events/flow" ? { paths: [], events: 0, verdicts: [], truncated: false }
      : path === "/api/v1/inventory" ? { agents: [], mcp_servers: [], repos: [], providers: [] }
      : path === "/api/v1/agent-registry" || path === "/api/v1/tally/registry/providers" ? []
      : path === "/api/v1/tally/findings" ? { sanctioned: [], unsanctioned: [], authorization_queue: [] }
      : path === "/api/v1/tally/findings/mcp/counts" ? { sanctioned: 0, unsanctioned: 0, authorization_queue: 0 }
      : path === "/api/v1/tally/connectors" ? { items: [], jobs: [] }
      : { items: [], next: null };
    return route.fulfill({ json });
  });
  const errors: string[] = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.goto("/overview");
  await page.getByRole("button", { name: /Tally discovery/ }).click();
  const assets = page.getByRole("region", { name: "Discovered assets", exact: true });
  const row = assets.getByRole("row").filter({ hasText: "Cursor" });
  await expect(row).toContainText("Installed software");
  await expect(row).toContainText("Reported installed");
  await assets.getByLabel("Inventory status").selectOption("Reported installed");
  await expect(row).toBeVisible();
  await row.getByRole("button", { name: "Cursor", exact: true }).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer).toContainText("Access denied");
  await expect(drawer).toContainText("does not establish enabled AI features, execution");
  await expect(drawer).toContainText("Not supplied by source");
  await expect(drawer).toContainText("2026-10-28.1");
  await expect(drawer.getByRole("button", { name: /^(Sanction|Unsanction|Use source policy)$/ })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await assets.getByLabel("Inventory status").selectOption("");
  state = "no_longer_reported";
  await page.getByLabel("Refresh overview").click();
  await expect(row).toContainText("No longer reported");
  await expect(page.getByRole("region", { name: "Overview event flow", exact: true })).not.toContainText("Cursor");
  expect(errors).toEqual([]);
});
