import { randomUUID } from "node:crypto";
import { expect, test } from "@playwright/test";
import { inventoryRows, openEvents } from "./live-evidence";

// Opt-in: creates an account and inventory only in a fresh disposable HTTPS installation.
test("MDM imports persist through the authenticated API and render lifecycle on the map", async ({ page, context, baseURL }) => {
  test.skip(process.env.TALLY_E2E_MDM_LIVE !== "1", "Requires a fresh disposable native HTTPS installation");
  expect(baseURL).toMatch(/^https:/);
  await context.clearCookies();
  const status = await context.request.get("/api/v1/auth/status");
  expect((await status.json()).first_user_registration_open, "Use an empty disposable database").toBe(true);
  await page.goto("/signin");
  await page.getByLabel("First name", { exact: true }).fill("MDM");
  await page.getByLabel("Last name", { exact: true }).fill("Fixture");
  await page.getByLabel("Email", { exact: true }).fill(`mdm-${randomUUID()}@example.test`);
  await page.getByLabel("Password", { exact: true }).fill(`fixture-${randomUUID()}`);
  await page.getByRole("button", { name: "Create account", exact: true }).click();
  await expect(page).toHaveURL(`${baseURL}/`);

  const source = process.env.TALLY_MDM_E2E_SOURCE ?? randomUUID();
  const start = Date.now() - 60_000;
  async function collect(offset: number, collection: string, installed: boolean) {
    const at = new Date(start + offset).toISOString();
    const request = {
      adapter: "intune_inventory", connector_instance_id: source, checkpoint: `mdm-v1:${start + offset}`,
      data: JSON.stringify({ provider: "intune", tenant: "browser-fixture", observed_at: at, devices: [{
        id: "device-one", hostname: "mdm-browser-laptop", users: [{ id: "owner", email: "owner@example.test", role: "associated_user" }],
        software: { status: collection, examined: installed ? 1 : 0, applications: installed ? [{ id: "cursor", name: "Cursor", version: "1.0" }] : [] },
      }] }),
    };
    const preview = await context.request.post("/api/v1/tally/imports/preview", { headers: { Origin: baseURL! }, data: request });
    expect(preview.ok(), await preview.text()).toBe(true);
    const receipt = await context.request.post("/api/v1/tally/imports", { headers: { Origin: baseURL! }, data: { ...request, confirm_canonical_digest: (await preview.json()).canonical_digest } });
    expect(receipt.ok(), await receipt.text()).toBe(true);
    expect((await receipt.json()).findings_updated).toBe(0);
  }
  if (!process.env.TALLY_MDM_E2E_SOURCE) await collect(0, "complete", true);
  const installed = await inventoryRows(page, "Cursor", "Cursor");
  await expect(installed.first()).toContainText("Installed; execution unknown");
  await expect(installed.first()).not.toContainText("No longer reported");
  await expect(page.getByRole("region", { name: "AI inventory", exact: true }).getByRole("button", { name: "Unknown agent", exact: true })).toHaveCount(0);
  await collect(1_000, "access_denied", false);
  await page.reload();
  await page.getByLabel("Data freshness details").click();
  await expect(page.getByRole("region", { name: "Data freshness", exact: true })).toContainText("Access denied: 1");
  const events = await context.request.get("/api/v1/tally/event-stream?kind=software_inventory&page_size=100");
  expect(events.ok()).toBe(true);
  const data = await events.json();
  expect(data.items).toHaveLength(1);
  expect(data.findings).toEqual([]);
  const queue = await context.request.get("/api/v1/tally/event-stream?kind=software_inventory&status=authorization_queue");
  expect((await queue.json()).total).toBe(0);
  const id = data.items[0].observation_id;
  expect(data.software_states[id]).toMatchObject({ state: "reported_installed", collection_status: "access_denied" });
  await openEvents(page);
  await page.getByRole("button", { name: `View event ${id}`, exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("Installed software");
  await expect(page.getByRole("dialog")).toContainText("Installation evidence");
  await expect(page.getByRole("dialog")).toContainText("Access denied");
  await expect(page.getByRole("dialog")).not.toContainText("AI service & destination");
  await collect(2_000, "complete", false);
  const removed = await inventoryRows(page, "Cursor", "Cursor");
  await expect(removed.first()).toContainText("No longer reported; last reported installed");
});
