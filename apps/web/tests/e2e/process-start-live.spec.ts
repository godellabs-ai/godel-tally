import { expect, test } from "@playwright/test";
import { loadRetainedEvent } from "./live-evidence";

test("EDR process candidates stay neutral in the live map and connector setup", async ({ page, context, baseURL }) => {
  test.skip(process.env.TALLY_E2E_PROCESS_LIVE !== "1", "Requires native process fixtures on a disposable HTTPS installation");
  await context.clearCookies();
  await page.goto("/signin");
  await page.getByLabel("Email", { exact: true }).fill(process.env.TALLY_RECEIVER_E2E_EMAIL!);
  await page.getByLabel("Password", { exact: true }).fill(process.env.TALLY_RECEIVER_E2E_PASSWORD!);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(`${baseURL}/`);
  for (const [source, label] of [
    ["fffffff1-6666-4666-8666-666666666661", "Rapid7 process starts"],
    ["fffffff2-6666-4666-8666-666666666662", "Defender process starts"],
    ["fffffff3-6666-4666-8666-666666666663", "CrowdStrike process starts"],
  ]) {
    const response = await context.request.get(`/api/v1/tally/event-stream?connector_id=${source}&kind=process_start&include_identity=true`);
    expect(response.ok(), await response.text()).toBe(true);
    const data = await response.json();
    expect(data.total).toBeGreaterThan(0);
    expect(data.findings).toEqual([]);
    const event = data.items[0];
    expect(event.inventory.user_role).toBe("process_account");
    expect(event.agent.state).toBe("start_reported");
    const eventButton = await loadRetainedEvent(page, event.observation_id, source);
    await page.getByRole("textbox", { name: "Search loaded agent map" }).fill(label);
    const map = page.getByRole("region", { name: "Agent estate map", exact: true });
    await expect(map.getByRole("button", { name: /^@modelcontextprotocol\/.*Process start · MCP candidate$/ }).first()).toBeVisible();
    await eventButton.click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("Process start reported");
    await expect(dialog).toContainText("Process account & endpoint");
    await expect(dialog).toContainText("process-preview@example.test");
    await expect(dialog).not.toContainText("Authorization queue");
    await expect(dialog).not.toContainText("PRIVATE_PROCESS_CANARY");
    await page.screenshot({ path: `/tmp/tally-process-browser/${source}.png`, fullPage: true });
    await dialog.getByRole("button", { name: "Close", exact: true }).click();
  }
  await page.goto("/connectors");
  await page.getByRole("tab", { name: /^Internet access & security/ }).click();
  await page.getByRole("heading", { name: "Rapid7 Process Start", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("Process Start");
  await expect(page.getByRole("dialog")).toContainText("API key");
  await page.keyboard.press("Escape");
  await page.getByRole("heading", { name: "Microsoft Defender EDR", exact: true }).click();
  await expect(page.getByLabel("Dataset", { exact: true })).toBeVisible();
  await page.screenshot({ path: "/tmp/tally-process-browser/connectors.png", fullPage: true });
});
