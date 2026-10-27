import { expect, test, type Page } from "@playwright/test";
import { agentEstateFixture } from "../fixtures/agent-estate";
import { eventStatus, type EventStreamResponse } from "../../lib/event-stream";

const overview = (page: Page) => page.getByRole("region", { name: "Agent estate map", exact: true });
const findings = (page: Page) => page.getByRole("region", { name: "Overview findings", exact: true });
const freshness = (page: Page) => page.getByRole("region", { name: "Data freshness", exact: true });

async function setup(page: Page, role = "admin") {
  const state = { fresh: false, denied: false, provider: false, model: false, syncs: 0, reads: 0, decisions: [] as unknown[], tableRequests: [] as URLSearchParams[] };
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
    if (url.pathname.endsWith("/event-stream")) {
      state.reads++;
      if (!url.searchParams.has("include_identity")) state.tableRequests.push(url.searchParams);
      return route.fulfill({ json: events(url.searchParams) });
    }
    return route.fulfill({ json: { items: [] } });
  });
  return state;
}

test("freshness stays compact inside the canvas top-right and survives a second visit", async ({ page }, info) => {
  await setup(page);
  await page.goto("/");
  await expect(freshness(page).locator('time[datetime="2026-10-26T01:00:00.000Z"]')).toBeVisible();
  await expect(freshness(page).locator('time[datetime="2026-10-26T01:00:00.000Z"]')).toHaveText(/26'th Oct 2026/);
  await freshness(page).locator("summary").click();
  await expect(freshness(page).locator('time[datetime="2026-10-25T12:00:00.000Z"]')).toBeVisible();
  await freshness(page).locator("summary").click();
  const bounds = await freshness(page).boundingBox();
  const canvas = await overview(page).boundingBox();
  const workspace = await page.getByRole("main").boundingBox();
  expect(Math.abs(canvas!.y - workspace!.y - 12)).toBeLessThan(1);
  expect(canvas!.height).toBeGreaterThanOrEqual(workspace!.height - 24);
  expect(Math.abs(bounds!.y - canvas!.y - 17)).toBeLessThan(2);
  expect(Math.abs(canvas!.x + canvas!.width - bounds!.x - bounds!.width - 17)).toBeLessThan(2);
  expect(bounds!.height).toBeLessThan(80);
  await page.screenshot({ path: info.outputPath("overview-freshness.png") });
  await page.goto("/signin"); await page.goto("/");
  await expect(freshness(page).locator('time[datetime="2026-10-26T01:00:00.000Z"]')).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(freshness(page).getByRole("button", { name: "Refresh data", exact: true })).toBeVisible();
  const mobileCanvas = await overview(page).boundingBox();
  const mobileFreshness = await freshness(page).boundingBox();
  expect(mobileFreshness!.x).toBeGreaterThan(mobileCanvas!.x);
  expect(mobileFreshness!.x + mobileFreshness!.width).toBeLessThan(mobileCanvas!.x + mobileCanvas!.width);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 2)).toBe(true);
  await page.screenshot({ path: info.outputPath("overview-mobile-freshness.png") });
});

test("refresh requests collection, keeps pending filters, and checks actual results later", async ({ page }) => {
  const state = await setup(page, "member");
  await page.clock.install(); await page.goto("/");
  await findings(page).getByRole("button", { name: "Authorization Queue", exact: true }).click();
  await freshness(page).getByRole("button", { name: "Refresh data", exact: true }).click();
  expect(state.syncs).toBe(1);
  await expect(freshness(page).getByRole("status")).toContainText("Refresh requested for 1 source");
  await expect(freshness(page).getByRole("status")).toContainText("1 already running; 1 paused");
  await expect(freshness(page).locator('time[datetime="2026-10-27T11:59:00.000Z"]')).toHaveCount(0);
  const before = state.reads; state.fresh = true;
  await page.clock.fastForward(8_000);
  await expect.poll(() => state.reads).toBeGreaterThan(before);
  await expect(freshness(page).locator('time[datetime="2026-10-27T11:59:00.000Z"]')).toBeVisible();
  await expect(findings(page).getByRole("button", { name: "Authorization Queue", exact: true })).toHaveAttribute("aria-pressed", "true");
  const syncs = state.syncs;
  await freshness(page).getByRole("button", { name: "Refresh overview" }).click();
  expect(state.syncs).toBe(syncs);
  await page.goto("/signin");
  const stopped = state.reads; await page.clock.fastForward(60_000);
  expect(state.reads).toBe(stopped);
});

test("Authorization Queue clears old filters, includes unlinked events, and scrolls to the matching table", async ({ page }) => {
  const state = await setup(page); await page.goto("/");
  await findings(page).getByRole("textbox", { name: "Search events" }).fill("no matching activity");
  await findings(page).getByRole("button", { name: "Apply filters" }).click();
  await page.getByRole("group", { name: "Map authorization" }).getByRole("button", { name: "Authorization Queue", exact: true }).click();
  await expect(findings(page).getByRole("textbox", { name: "Search events" })).toHaveValue("");
  await expect(findings(page).getByRole("table").locator("tbody tr")).toHaveCount(3);
  await expect(findings(page).getByRole("button", { name: "View event mcp-event", exact: true })).toHaveText("Review");
  await expect(findings(page)).toBeFocused();
  await expect.poll(async () => (await findings(page).boundingBox())!.y).toBeLessThan(200);
  expect(state.tableRequests.at(-1)?.get("status")).toBe("authorization_queue");
  expect(state.tableRequests.at(-1)?.get("snapshot")).toBe(String(Date.parse("2026-10-26T12:00:00Z")));
  await findings(page).getByRole("button", { name: "View event mcp-event", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("No provider or model decision is linked to this event");
  await expect(page.getByRole("dialog").getByRole("link", { name: "Open AI Registry" })).toBeVisible();
});

test("a source person's review badge opens their activity, and both decisions update map and table", async ({ page }) => {
  const state = await setup(page); await page.goto("/");
  await overview(page).getByRole("button", { name: /^Corp IT / }).click();
  await overview(page).getByRole("button", { name: /^Authorization Queue for alice@example.test/ }).click();
  await expect(findings(page).getByRole("textbox", { name: "Search events" })).toHaveValue("alice@example.test");
  await expect(findings(page).getByRole("table").locator("tbody tr")).toHaveCount(2);
  await findings(page).getByRole("button", { name: "View event edr-event", exact: true }).click();
  const panel = page.getByRole("dialog");
  await expect(panel).toContainText("applies to that provider or model across Tally");
  await panel.getByRole("button", { name: "Sanction provider AI provider", exact: true }).click();
  await expect(panel).toContainText("Review the remaining provider or model to finish");
  await panel.getByRole("button", { name: "Sanction model Review model", exact: true }).click();
  await expect(panel).toHaveCount(0);
  expect(state.decisions).toEqual([
    { provider_ids: ["provider-0"], model_ids: [], sanctioned: true },
    { provider_ids: [], model_ids: ["review-model"], sanctioned: true },
  ]);
  await expect(findings(page).getByRole("button", { name: "View event edr-event", exact: true })).toHaveCount(0);
  await expect(overview(page).getByRole("button", { name: "Authorization Queue (all activity) · AI estate (2 loaded)", exact: true })).toBeVisible();
});

test("refused syncs and decisions stay visible and do not claim success", async ({ page }) => {
  const state = await setup(page); state.denied = true; await page.goto("/");
  await freshness(page).getByRole("button", { name: "Refresh data", exact: true }).click();
  await expect(freshness(page).getByRole("alert")).toContainText("Collection is unavailable");
  await findings(page).getByRole("button", { name: "View event edr-event", exact: true }).click();
  const panel = page.getByRole("dialog");
  await panel.getByRole("button", { name: "Sanction provider AI provider", exact: true }).click();
  await expect(panel.getByRole("alert")).toContainText("Decision was refused");
  expect(state.provider).toBe(false);
  await expect(panel.getByRole("button", { name: "Sanction provider AI provider", exact: true })).toBeEnabled();
});

test("a partial review is reflected after closing and reopening the event", async ({ page }) => {
  await setup(page); await page.goto("/");
  await findings(page).getByRole("button", { name: "View event edr-event", exact: true }).click();
  const panel = page.getByRole("dialog");
  await panel.getByRole("button", { name: "Sanction provider AI provider", exact: true }).click();
  await expect(panel).toContainText("Review the remaining provider or model to finish");
  await panel.getByRole("button", { name: "Close", exact: true }).click();
  await findings(page).getByRole("button", { name: "View event edr-event", exact: true }).click();
  await expect(panel.getByRole("button", { name: "Sanction provider AI provider", exact: true })).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Sanction model Review model", exact: true })).toBeVisible();
});
