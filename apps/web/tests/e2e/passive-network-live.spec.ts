import { expect, test } from "@playwright/test";

test("passive DNS and proxy evidence keeps source meaning through the public UI", async ({ page, context, baseURL }) => {
  test.skip(process.env.TALLY_E2E_PASSIVE_LIVE !== "1", "Requires the authorized native receiver fixtures");
  expect(baseURL).toMatch(/^https:/);
  await page.goto("/signin");
  await page.getByLabel("Email", { exact: true }).fill(process.env.TALLY_RECEIVER_E2E_EMAIL!);
  await page.getByLabel("Password", { exact: true }).fill(process.env.TALLY_RECEIVER_E2E_PASSWORD!);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(`${baseURL}/`);

  for (const [source, label, kind] of [
    ["ddddddd1-7777-4777-8777-777777777771", "Route 53 · synthetic", "dns_query"],
    ["ddddddd2-7777-4777-8777-777777777772", "Corporate DNS · synthetic", "dns_query"],
    ["ddddddd3-7777-4777-8777-777777777773", "Corporate proxy · synthetic", "http_metadata"],
  ]) {
    const response = await context.request.get(`/api/v1/tally/event-stream?connector_id=${source}&page_size=100`);
    expect(response.ok(), await response.text()).toBe(true);
    const data = await response.json();
    expect(data.total).toBeGreaterThanOrEqual(2);
    expect(JSON.stringify(data)).not.toContain("PASSIVE_PRIVATE_CANARY");
    const event = data.items.find((e: { kind: string; destination?: { host?: string } }) => e.kind === kind && e.destination?.host === "api.openai.com");
    expect(event).toBeTruthy();
    expect(event.service?.ai_request).not.toBe(true);
    expect(event.network?.request_count).toBeUndefined();
    expect(event.mcp).toBeUndefined();
    await page.getByRole("textbox", { name: "Search loaded agent map" }).fill(label);
    const map = page.getByRole("region", { name: "Agent estate map", exact: true });
    const destinations = map.getByRole("button", { name: /^api\.openai\.com / });
    // The DNS fixture has two source-scoped devices contacting the same destination.
    // Both paths must survive; a unique-label assertion would incorrectly require a merge.
    const paths = source === "ddddddd2-7777-4777-8777-777777777772" ? 2 : 1;
    await expect(destinations).toHaveCount(paths);
    for (let index = 0; index < paths; index++) await expect(destinations.nth(index)).toBeVisible();
    await page.getByRole("button", { name: `View event ${event.observation_id}`, exact: true }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("api.openai.com");
    await expect(dialog).not.toContainText("PASSIVE_PRIVATE_CANARY");
    await dialog.getByRole("button", { name: "Close", exact: true }).click();
  }

  await page.goto("/connectors");
  await page.getByRole("tab", { name: /^Internet access & security/ }).click();
  for (const name of ["Route 53 Resolver logs", "Corporate DNS logs", "Corporate proxy logs"]) {
    await page.getByRole("heading", { name, exact: true }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("docs/passive-network.md");
    await expect(dialog.getByText(/Upload/i).first()).toBeVisible();
    await page.keyboard.press("Escape");
  }
  await page.screenshot({ path: "/tmp/tally-passive-browser/connectors.png", fullPage: true });
});
