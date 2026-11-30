import { expect, test } from "@playwright/test";
import { randomUUID } from "node:crypto";
import { inventoryRows, openEvents } from "./live-evidence";

test("Teams HTTP-acquired installations retain scope, associations and setup permissions", async ({ page, context, baseURL }) => {
  test.skip(process.env.TALLY_E2E_TEAMS_LIVE !== "1", "Requires the authorized HTTPS preview and native Teams HTTP fixture");
  const source = process.env.TALLY_TEAMS_E2E_SOURCE!;
  expect(source).toBeTruthy();
  await page.goto("/signin");
  await page.getByLabel("Email", { exact: true }).fill(process.env.TALLY_RECEIVER_E2E_EMAIL!);
  await page.getByLabel("Password", { exact: true }).fill(process.env.TALLY_RECEIVER_E2E_PASSWORD!);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(`${baseURL}/`);
  const response = await context.request.get(`/api/v1/tally/event-stream?connector_id=${source}&page_size=100&include_identity=true`);
  expect(response.ok(), await response.text()).toBe(true);
  const data = await response.json();
  expect(data.findings).toEqual([]);
  expect(JSON.stringify(data)).not.toContain("CANARY");
  const event = data.items.find((e: { saas_inventory?: { scope_kind: string; evidence: { type: string } } }) => e.saas_inventory?.scope_kind === "user" && e.saas_inventory.evidence.type === "record");
  expect(event.actor?.identity).toBeUndefined();
  expect(event.service?.ai_request).not.toBe(true);
  expect(data.saas_inventory_states[event.observation_id].state).toBe("reported_present");
  const connectors = await context.request.get("/api/v1/tally/connectors");
  const state = await connectors.json();
  const run = state.saas_inventory_runs.find((r: { connector_instance_id: string }) => r.connector_instance_id === source);
  expect(run.status).toBe("complete");
  expect(run.failed_scopes).toBe(0);
  const rows = await inventoryRows(page, "Teams installations", "ChatGPT");
  await expect(rows.first()).toContainText("Installed; execution unknown");
  await openEvents(page);
  await page.getByRole("button", { name: `View event ${event.observation_id}`, exact: true }).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer).toContainText("Associated subject");
  await expect(drawer).toContainText("Not a request actor");
  await expect(drawer.getByLabel("SaaS inventory evidence")).toContainText("User · 66666666-6666-4666-8666-666666666666");
  await expect(drawer).toContainText("Reported present");
  await expect(drawer.getByRole("button", { name: /Sanction/ })).toHaveCount(0);
  await page.screenshot({ path: "/tmp/tally-teams-browser/inventory.png", fullPage: true });
  await drawer.getByRole("button", { name: "Close", exact: true }).click();
  for (const item of state.items.filter((c: { friendly_name?: string; connector_type: string }) => c.friendly_name === "Teams setup · synthetic paused" && c.connector_type === "teams_inventory_v1")) {
    expect(state.jobs.some((j: { connector_instance_id: string }) => j.connector_instance_id === item.connector_instance_id)).toBe(false);
    const events = await context.request.get(`/api/v1/tally/event-stream?connector_id=${item.connector_instance_id}&page_size=1`);
    expect((await events.json()).items).toEqual([]);
    const removed = await context.request.delete(`/api/v1/tally/connectors/${item.connector_instance_id}`, { headers: { origin: baseURL! } });
    expect(removed.ok(), await removed.text()).toBe(true);
  }
  await page.goto("/connectors");
  await page.getByRole("tab", { name: /SaaS apps & licenses/ }).click();
  await page.getByRole("heading", { name: "Microsoft Teams app inventory", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "New", exact: true }).click();
  await expect(page.getByLabel("Directory tenant ID", { exact: true })).toBeEnabled();
  await expect(page.getByLabel("Application client ID", { exact: true })).toBeEnabled();
  await expect(page.getByLabel(/^Client secret/)).toHaveAttribute("type", "password");
  await expect(page.getByRole("dialog")).not.toContainText("Could not load the existing configuration");
  await expect(page.getByRole("dialog")).toContainText("TeamsAppInstallation.ReadForTeam.All");
  await expect(page.getByRole("dialog")).toContainText("TeamsAppInstallation.ReadForUser.All");
  await expect(page.getByLabel("Collect personal user app installations", { exact: true })).not.toBeChecked();
  await page.screenshot({ path: "/tmp/tally-teams-browser/setup.png", fullPage: true });
  const tenant = randomUUID(), client = randomUUID();
  await page.getByRole("textbox", { name: "Friendly Name", exact: true }).fill("Teams setup · synthetic paused");
  await page.getByLabel("Directory tenant ID", { exact: true }).fill(tenant);
  await page.getByLabel("Application client ID", { exact: true }).fill(client);
  await page.getByLabel(/^Client secret/).fill("synthetic-teams-setup-secret");
  await page.getByLabel("Collect personal user app installations", { exact: true }).check();
  await page.getByLabel("Pause Connector", { exact: true }).check();
  const savedResponse = page.waitForResponse(r => r.request().method() === "POST" && new URL(r.url()).pathname === "/api/v1/tally/connectors/schedules");
  await page.getByRole("button", { name: "Add Connector", exact: true }).click();
  const saved = await savedResponse;
  expect(saved.ok(), await saved.text()).toBe(true);
  const job = await saved.json();
  try {
    expect(job.status).toBe("paused");
    expect(job.leased).toBe(false);
    expect(job.privacy.credentials_sealed).toBe(true);
    const configuration = await context.request.get(`/api/v1/tally/connectors/${job.connector_instance_id}/configuration`);
    expect(configuration.ok(), await configuration.text()).toBe(true);
    const form = await configuration.json();
    expect(form.fields.tenant_id).toBe(tenant);
    expect(form.fields.client_id).toBe(client);
    expect(form.fields.collect_user_apps).toBe("true");
    expect(form.fields.client_secret).toBeUndefined();
    expect(form.credential_reentry_required).toBe(false);
  } finally {
    const removed = await context.request.delete(`/api/v1/tally/connectors/${job.connector_instance_id}`, { headers: { origin: baseURL! } });
    expect(removed.ok(), await removed.text()).toBe(true);
  }

});

test("typed schedule options persist through the authenticated API without exposing secrets", async ({ page, context, baseURL }) => {
  test.skip(process.env.TALLY_E2E_TEAMS_LIVE !== "1", "Requires the authorized HTTPS preview");
  await page.goto("/signin");
  await page.getByLabel("Email", { exact: true }).fill(process.env.TALLY_RECEIVER_E2E_EMAIL!);
  await page.getByLabel("Password", { exact: true }).fill(process.env.TALLY_RECEIVER_E2E_PASSWORD!);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(`${baseURL}/`);
  const cases = [
    { source_kind: "entra_oauth", tenant_id: randomUUID(), client_id: randomUUID(), client_secret: "synthetic-schedule-secret", collect_sign_ins: true, sign_in_window_seconds: 600 },
    { source_kind: "rapid7_edr", region: "us", log_id: randomUUID(), api_key: "synthetic-schedule-secret" },
    { source_kind: "rapid7_processes", region: "us", log_id: randomUUID(), api_key: "synthetic-schedule-secret" },
    { source_kind: "netskope", tenant_url: `https://synthetic-${randomUUID()}.goskope.com`, event_type: "page", api_token: "synthetic-schedule-secret" },
  ];
  for (const source of cases) {
    const saved = await context.request.post("/api/v1/tally/connectors/schedules", { headers: { origin: baseURL! }, data: {
      ...source, interval_seconds: 300, paused: true, acknowledge_source_access: true, friendly_name: `Synthetic paused ${source.source_kind}`,
    } });
    expect(saved.ok(), await saved.text()).toBe(true);
    const job = await saved.json();
    try {
      expect(job.status).toBe("paused");
      expect(job.leased).toBe(false);
      expect(job.attempt_count).toBe(0);
      expect(job.privacy.credentials_sealed).toBe(true);
      const configuration = await context.request.get(`/api/v1/tally/connectors/${job.connector_instance_id}/configuration`);
      expect(configuration.ok(), await configuration.text()).toBe(true);
      expect(await configuration.text()).not.toContain("synthetic-schedule-secret");
      const form = await configuration.json();
      expect(form.credential_reentry_required).toBe(false);
      if (source.source_kind === "entra_oauth") {
        expect(form.fields.collect_sign_ins).toBe("true");
        expect(form.fields.sign_in_window_seconds).toBe("600");
      }
    } finally {
      const removed = await context.request.delete(`/api/v1/tally/connectors/${job.connector_instance_id}`, { headers: { origin: baseURL! } });
      expect(removed.ok(), await removed.text()).toBe(true);
    }
  }
});
