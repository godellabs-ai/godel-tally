import { expect, test, type Page } from "@playwright/test";
import { agentEstateFixture } from "../fixtures/agent-estate";
import { inventoryDetail, inventoryItems, inventoryPage, review } from "../fixtures/ai-inventory";
import { eventStatus, type EventStreamResponse } from "../../lib/event-stream";

const inventory = (page: Page) => page.getByRole("region", { name: "AI inventory", exact: true });
const findings = (page: Page) => page.getByRole("region", { name: "Overview findings", exact: true });
const freshness = (page: Page) => page.getByRole("region", { name: "Data freshness", exact: true });

async function setup(page: Page, role = "admin") {
  const state = { fresh: false, denied: false, provider: false, model: false, syncs: 0, reads: 0, decisions: [] as unknown[], tableRequests: [] as URLSearchParams[], inventoryRequests: [] as URLSearchParams[] };
  const items = () => {
    const rows = inventoryItems();
    rows[1].review = review(state.provider ? true : null, true);
    if (state.fresh) rows[1].last_activity = Date.parse("2026-10-29T07:59:00Z");
    return rows;
  };
  await page.route("**/api/v1/auth/**", route => route.fulfill({ json: { user: { id: "reviewer", role, email: "reviewer@example.test" } } }));
  function events(params: URLSearchParams): EventStreamResponse {
    const data = agentEstateFixture();
    data.snapshot = Number(params.get("snapshot") ?? Date.parse(state.fresh ? "2026-10-27T12:00:00Z" : "2026-10-26T12:00:00Z"));
    data.findings = data.findings.filter(f => !["mcp-event", "proxy-event"].includes(f.observation_id));
    const pending = data.findings.find(f => f.observation_id === "edr-event")!;
    pending.provider.sanctioned = state.provider ? true : null;
    pending.model = { id: "review-model", key: "review-model", name: "Review model", sanctioned: state.model ? true : null };
    pending.status = state.provider && state.model ? "sanctioned" : "authorization_queue";
    if (state.fresh) data.items[0].observed_at = "2026-10-27T11:59:00Z";
    const status = params.get("status");
    data.items = data.items.filter(event => (!status || status === "all" || eventStatus({ event, connector: "Source", findings: data.findings.filter(f => f.observation_id === event.observation_id) }) === status)
      && (!params.get("q") || JSON.stringify(event).includes(params.get("q")!))
      && (!params.get("kind") || event.kind === params.get("kind")));
    data.total = data.items.length;
    data.findings = data.findings.filter(f => data.items.some(event => event.observation_id === f.observation_id));
    return data;
  }
  await page.route("**/api/v1/tally/**", async route => {
    const url = new URL(route.request().url());
    if (url.pathname.endsWith("/connectors/sync")) {
      state.syncs++;
      return state.denied ? route.fulfill({ status: 403, json: { error: "Collection is unavailable to this account" } })
        : route.fulfill({ json: { requested_at: "2026-10-27T11:58:00Z", triggered: 1, skipped_leased: 1, skipped_paused: 1, jobs: [], content_retained: false } });
    }
    if (url.pathname.endsWith("/connectors")) return route.fulfill({ json: { items: [{ connector_instance_id: "edr", health: "healthy", last_success_at: state.fresh ? "2026-10-27T12:00:00Z" : "2026-10-25T12:00:00Z" }], jobs: [] } });
    if (url.pathname.endsWith("/registry/sanctions")) {
      const body = route.request().postDataJSON(); state.decisions.push(body);
      if (state.denied) return route.fulfill({ status: 403, json: { error: "Decision was refused" } });
      if (body.provider_ids.length) state.provider = true;
      if (body.model_ids.length) state.model = true;
      return route.fulfill({ json: { affected: 1 } });
    }
    if (url.pathname.endsWith("/ai-inventory")) {
      state.reads++; state.inventoryRequests.push(url.searchParams);
      return route.fulfill({ json: inventoryPage(url.searchParams, items()) });
    }
    if (url.pathname.includes("/ai-inventory/")) return route.fulfill({ json: inventoryDetail(decodeURIComponent(url.pathname.split("/").pop()!), items()) });
    if (url.pathname.endsWith("/event-stream")) {
      if (!url.searchParams.has("include_identity")) state.tableRequests.push(url.searchParams);
      return route.fulfill({ json: events(url.searchParams) });
    }
    return route.fulfill({ json: { items: [] } });
  });
  return state;
}

test("freshness stays compact beside the inventory heading and survives a second visit", async ({ page }, info) => {
  await setup(page);
  await page.goto("/?layout=list");
  const latest = 'time[datetime="2026-10-29T07:00:00.000Z"]';
  await expect(freshness(page).locator(latest)).toBeVisible();
  await freshness(page).getByRole("button", { name: "Data freshness details" }).click();
  await expect(freshness(page).locator('time[datetime="2026-10-25T12:00:00.000Z"]')).toBeVisible();
  await expect(freshness(page)).toContainText("Inventory grouped at");
  await freshness(page).getByRole("button", { name: "Data freshness details" }).click();
  const bounds = await freshness(page).boundingBox();
  const list = await inventory(page).boundingBox();
  expect(bounds!.height).toBeLessThan(80);
  expect(bounds!.y).toBeLessThan(list!.y);
  await page.screenshot({ path: info.outputPath("overview-freshness.png") });
  await page.goto("/signin"); await page.goto("/?layout=list");
  await expect(freshness(page).locator(latest)).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(freshness(page).getByRole("button", { name: "Refresh data", exact: true })).toBeVisible();
  const mobile = await freshness(page).boundingBox();
  expect(mobile!.x).toBeGreaterThanOrEqual(0);
  expect(mobile!.x + mobile!.width).toBeLessThanOrEqual(390);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 2)).toBe(true);
  await page.screenshot({ path: info.outputPath("overview-mobile-freshness.png") });
});

test("refresh requests collection, keeps filters, and checks actual results later", async ({ page }) => {
  const state = await setup(page, "member");
  await page.clock.install(); await page.goto("/?layout=list");
  await page.getByRole("button", { name: /^Filters/ }).click();
  await page.getByRole("group", { name: "More filters" }).getByRole("button", { name: "Surface", exact: true }).click();
  await page.getByRole("option", { name: /Network \/ browser/ }).click();
  await page.keyboard.press("Escape");
  await expect.poll(() => state.inventoryRequests.at(-1)?.get("surface")).toBe("network");
  await freshness(page).getByRole("button", { name: "Refresh data", exact: true }).click();
  expect(state.syncs).toBe(1);
  await expect(freshness(page).getByRole("status")).toContainText("Refresh requested for 1 source");
  await expect(freshness(page).getByRole("status")).toContainText("1 already running; 1 paused");
  await expect(freshness(page).locator('time[datetime="2026-10-29T07:59:00.000Z"]')).toHaveCount(0);
  const before = state.reads; state.fresh = true;
  await page.clock.fastForward(8_000);
  await expect.poll(() => state.reads).toBeGreaterThan(before);
  await expect(freshness(page).locator('time[datetime="2026-10-29T07:59:00.000Z"]')).toBeVisible();
  expect(state.inventoryRequests.at(-1)?.get("surface")).toBe("network");
  expect(state.inventoryRequests.at(-1)?.get("fresh")).toBe("true");
  await expect(page.getByLabel("Active filters")).toContainText("Network / browser");
  const syncs = state.syncs;
  await freshness(page).getByRole("button", { name: "Refresh overview" }).click();
  expect(state.syncs).toBe(syncs);
  await page.goto("/signin");
  const stopped = state.reads; await page.clock.fastForward(60_000);
  expect(state.reads).toBe(stopped);
});

test("Authorization Queue links open the event review with its status and unlinked events", async ({ page }) => {
  const state = await setup(page); await page.goto("/?view=authorization#findings");
  await expect(findings(page).getByRole("button", { name: "Authorization Queue", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(findings(page).getByRole("table").locator("tbody tr")).toHaveCount(3);
  await expect(findings(page).getByRole("button", { name: "View event mcp-event", exact: true })).toHaveText("Review");
  expect(state.tableRequests.at(-1)?.get("status")).toBe("authorization_queue");
  await expect(page).toHaveURL(/view=authorization#findings$/);
  await findings(page).getByRole("button", { name: "View event mcp-event", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("No provider or model decision is linked to this event");
  await expect(page.getByRole("dialog").getByRole("link", { name: "Open AI Registry" })).toBeVisible();
});

test("provider decisions from the inventory drawer and from events update both views", async ({ page }) => {
  const state = await setup(page); await page.goto("/?layout=list");
  await inventory(page).locator('[data-inventory-key="openai-lap042"]').getByRole("button", { name: "OpenAI API", exact: true }).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer).toContainText("Provider decision in the AI registry");
  const before = state.inventoryRequests.length;
  await drawer.getByRole("button", { name: "Sanction", exact: true }).click();
  await expect.poll(() => state.decisions).toEqual([{ provider_ids: ["provider-openai"], model_ids: [], sanctioned: true }]);
  // A decision refetches; the server refreshes review state without rebuilding the estate.
  await expect.poll(() => state.inventoryRequests.length).toBeGreaterThan(before);
  expect(state.inventoryRequests.at(-1)?.get("fresh")).toBeNull();
  await expect(drawer).toContainText("Sanctioned");
  await page.keyboard.press("Escape");
  await page.goto("/?view=authorization#findings");
  await findings(page).getByRole("button", { name: "View event edr-event", exact: true }).click();
  const panel = page.getByRole("dialog");
  await expect(panel).toContainText("applies to that provider or model across Tally");
  await panel.getByRole("button", { name: "Sanction model Review model", exact: true }).click();
  await expect(panel).toHaveCount(0);
  expect(state.decisions.at(-1)).toEqual({ provider_ids: [], model_ids: ["review-model"], sanctioned: true });
  await expect(findings(page).getByRole("button", { name: "View event edr-event", exact: true })).toHaveCount(0);
});

test("refused syncs and decisions stay visible and do not claim success", async ({ page }) => {
  const state = await setup(page); state.denied = true; await page.goto("/?layout=list");
  await freshness(page).getByRole("button", { name: "Refresh data", exact: true }).click();
  await expect(freshness(page).getByRole("alert")).toContainText("Collection is unavailable");
  await inventory(page).locator('[data-inventory-key="openai-lap042"]').getByRole("button", { name: "OpenAI API", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Sanction", exact: true }).click();
  await expect(page.getByRole("dialog").getByRole("alert")).toContainText("Decision was refused");
  await expect(page.getByRole("dialog")).toContainText("Awaiting decision");
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Events", exact: true }).click();
  await findings(page).getByRole("button", { name: "View event edr-event", exact: true }).click();
  const panel = page.getByRole("dialog");
  await panel.getByRole("button", { name: "Sanction provider AI provider", exact: true }).click();
  await expect(panel.getByRole("alert")).toContainText("Decision was refused");
  expect(state.provider).toBe(false);
  await expect(panel.getByRole("button", { name: "Sanction provider AI provider", exact: true })).toBeEnabled();
});

test("a partial review is reflected after closing and reopening the event", async ({ page }) => {
  await setup(page); await page.goto("/#findings");
  await findings(page).getByRole("button", { name: "View event edr-event", exact: true }).click();
  const panel = page.getByRole("dialog");
  await panel.getByRole("button", { name: "Sanction provider AI provider", exact: true }).click();
  await expect(panel).toContainText("Review the remaining provider or model to finish");
  await panel.getByRole("button", { name: "Close", exact: true }).click();
  await findings(page).getByRole("button", { name: "View event edr-event", exact: true }).click();
  await expect(panel.getByRole("button", { name: "Sanction provider AI provider", exact: true })).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Sanction model Review model", exact: true })).toBeVisible();
});
