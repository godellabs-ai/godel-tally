import { expect, type Page } from "@playwright/test";

/** Load map evidence and filter the independent event table to the fixture's source. */
export async function loadRetainedEvent(page: Page, observationId: string, connectorId: string) {
  const overview = page.getByRole("region", { name: "Agent overview", exact: true });
  const loaded = page.getByRole("status").filter({ hasText: /retained events loaded/ });
  await expect(loaded).toBeVisible();
  const more = page.getByRole("button", { name: "Load more evidence", exact: true });
  for (let pageNumber = 0; pageNumber < 20 && await more.count() > 0; pageNumber += 1) {
    await expect(more).toBeEnabled();
    const responsePromise = page.waitForResponse(r => new URL(r.url()).pathname === "/api/v1/tally/event-stream" && r.request().method() === "GET");
    await more.click();
    const response = await responsePromise;
    expect(response.ok(), await response.text()).toBe(true);
    await expect(overview).toHaveAttribute("aria-busy", "false");
    await expect(loaded).toBeVisible();
  }
  await expect(more).toHaveCount(0);
  const filters = page.getByRole("form", { name: "Event filters" });
  const toggle = filters.getByRole("button", { name: "Filters", exact: true });
  if (await toggle.getAttribute("aria-expanded") !== "true") await toggle.click();
  await filters.getByRole("combobox", { name: "Connector", exact: true }).selectOption(connectorId);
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
