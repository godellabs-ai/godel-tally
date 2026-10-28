import { expect, test } from "@playwright/test";
import { loadRetainedEvent } from "./live-evidence";

test("continuous proxy and firewall delivery uses the existing map and evidence", async ({ page, context, baseURL }) => {
  test.skip(process.env.TALLY_E2E_RECEIVER_LIVE !== "1", "Requires native receiver intake fixtures and a disposable HTTPS installation");
  expect(baseURL).toMatch(/^https:/);
  await context.clearCookies();
  await page.goto("/signin");
  await page.getByLabel("Email", { exact: true }).fill(process.env.TALLY_RECEIVER_E2E_EMAIL!);
  await page.getByLabel("Password", { exact: true }).fill(process.env.TALLY_RECEIVER_E2E_PASSWORD!);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(`${baseURL}/`);

  for (const [source, label, actor] of [
    [process.env.TALLY_ZSCALER_E2E_SOURCE!, "Zscaler forwarding", "proxy-preview@example.test"],
    [process.env.TALLY_PALO_E2E_SOURCE!, "Palo Alto forwarding", "firewall-preview@example.test"],
  ]) {
    expect(source).toBeTruthy();
    const response = await context.request.get(`/api/v1/tally/event-stream?connector_id=${source}&page_size=100`);
    expect(response.ok(), await response.text()).toBe(true);
    const data = await response.json();
    expect(data.total).toBeGreaterThanOrEqual(2);
    expect(JSON.stringify(data)).not.toContain("PRIVATE_RECEIVER_CANARY");
    const request = data.items.find((e: { kind: string; destination?: { host?: string } }) => e.kind === "http_metadata" && e.destination?.host === "api.anthropic.com");
    expect(request).toBeTruthy();
    expect(request.kind).toBe("http_metadata");
    expect(request.actor.identity.email).toBe(actor);
    expect(request.service.declared_model_id).toBeUndefined();
    expect(request.process).toBeUndefined();
    expect(request.mcp).toBeUndefined();
    const eventButton = await loadRetainedEvent(page, request.observation_id, source);
    await page.getByRole("textbox", { name: "Search loaded agent map" }).fill(label);
    const map = page.getByRole("region", { name: "Agent estate map", exact: true });
    await expect(map.getByRole("button", { name: /^api\.anthropic\.com / })).toBeVisible();
    await eventButton.click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("api.anthropic.com");
    await expect(dialog).toContainText(actor);
    await expect(dialog).not.toContainText("PRIVATE_RECEIVER_CANARY");
    await page.screenshot({ path: `/tmp/tally-receiver-browser/${source}.png`, fullPage: true });
    await dialog.getByRole("button", { name: "Close", exact: true }).click();
  }

  await page.goto("/connectors");
  await page.getByRole("tab", { name: /^Internet access & security/ }).click();
  for (const name of ["Zscaler ZIA / NSS", "Palo Alto Networks"]) {
    await page.getByRole("heading", { name, exact: true }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("tallyd collector receive");
    await expect(dialog).toContainText("HTTPS");
    await page.keyboard.press("Escape");
  }
  await page.screenshot({ path: "/tmp/tally-receiver-browser/connectors.png", fullPage: true });
});
