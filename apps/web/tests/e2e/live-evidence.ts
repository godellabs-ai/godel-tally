import { expect, type Locator, type Page } from "@playwright/test";

/**
 * Search the backend-grouped AI inventory and return the rows for an AI item. Search, grouping and
 * totals are server-side, so one request covers the whole retained estate, not a loaded page.
 */
export async function inventoryRows(page: Page, query: string, name: string | RegExp): Promise<Locator> {
  const response = page.waitForResponse(r => {
    const url = new URL(r.url());
    return url.pathname === "/api/v1/tally/ai-inventory" && url.searchParams.get("q") === query && r.request().method() === "GET";
  });
  await page.goto(`/?layout=list&q=${encodeURIComponent(query)}`);
  const result = await response;
  expect(result.ok(), await result.text()).toBe(true);
  const inventory = page.getByRole("region", { name: "AI inventory", exact: true });
  await expect(inventory).toHaveAttribute("aria-busy", "false");
  return inventory.locator("[data-inventory-key]").filter({ has: page.getByRole("button", { name, exact: typeof name === "string" }) });
}

/** Open the raw event stream, where every retained observation stays individually reviewable. */
export async function openEvents(page: Page) {
  await page.getByRole("button", { name: "Events", exact: true }).click();
  const findings = page.getByRole("region", { name: "Overview findings", exact: true });
  await expect(findings.getByRole("table")).toBeVisible();
  return findings;
}

/** Filter the event stream to the fixture's source and return the exact retained event. */
export async function loadRetainedEvent(page: Page, observationId: string, connectorId: string) {
  await openEvents(page);
  const filters = page.getByRole("form", { name: "Event filters" });
  const toggle = filters.getByRole("button", { name: "Filters", exact: true });
  if (await toggle.getAttribute("aria-expanded") !== "true") await toggle.click();
  await filters.getByRole("button", { name: "Connector", exact: true }).click();
  await page.locator(`[role="option"][data-value="${connectorId}"]`).click();
  const filtered = page.waitForResponse(r => {
    const url = new URL(r.url());
    return url.pathname === "/api/v1/tally/event-stream" && url.searchParams.get("connector_id") === connectorId && r.request().method() === "GET";
  });
  await filters.getByRole("button", { name: "Apply filters", exact: true }).click();
  const response = await filtered;
  expect(response.ok(), await response.text()).toBe(true);
  const event = page.getByRole("button", { name: `View event ${observationId}`, exact: true });
  await expect(event).toBeVisible();
  return event;
}
