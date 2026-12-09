import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { fillerItems, inventoryDetail, inventoryGraph, inventoryItems, inventoryPage } from "../fixtures/ai-inventory";
import { eventStreamFixture } from "../fixtures/event-stream";

type Options = { items?: ReturnType<typeof inventoryItems>; fail?: boolean };
async function setup(page: Page, options: Options = {}) {
  const requests: URLSearchParams[] = [];
  const items = options.items ?? inventoryItems();
  if (!process.env.TALLY_E2E_STORAGE_STATE) await page.context().addCookies([{ name: "tally_session", value: "estate-test", url: test.info().project.use.baseURL! }]);
  await page.route("**/api/v1/auth/**", route => route.fulfill({ json: { user: { id: "estate-test", role: "admin", email: "estate@example.test" } } }));
  await page.route("**/api/v1/tally/**", route => {
    const url = new URL(route.request().url());
    if (url.pathname.endsWith("/ai-inventory/graph")) return route.fulfill({ json: inventoryGraph(url.searchParams, items) });
    if (url.pathname.endsWith("/ai-inventory")) {
      requests.push(url.searchParams);
      return options.fail ? route.fulfill({ status: 503, json: { error: "unavailable" } }) : route.fulfill({ json: inventoryPage(url.searchParams, items) });
    }
    if (url.pathname.endsWith("/identities")) {
      const q = (url.searchParams.get("q") ?? "").toLowerCase();
      const all = Array.from({ length: 120 }, (_, n) => ({ label: `person${String(n).padStart(3, "0")}@example.test`, role: "grant_subject", role_label: "user who consented", evidence: "Access granted" })).filter(i => i.label.includes(q));
      const offset = Number(url.searchParams.get("offset") ?? 0), limit = Number(url.searchParams.get("limit") ?? 50);
      return route.fulfill({ json: { total: all.length, items: all.slice(offset, offset + limit), next_offset: offset + limit < all.length ? offset + limit : null } });
    }
    if (url.pathname.includes("/ai-inventory/")) {
      const detail = inventoryDetail(decodeURIComponent(url.pathname.split("/").pop()!), items);
      return detail ? route.fulfill({ json: detail }) : route.fulfill({ status: 404, json: { error: "inventory_item_not_found" } });
    }
    if (url.pathname.endsWith("/event-stream")) return route.fulfill({ json: eventStreamFixture(url.searchParams) });
    if (url.pathname.endsWith("/connectors")) return route.fulfill({ json: { items: [], jobs: [] } });
    return route.fulfill({ json: { items: [] } });
  });
  return requests;
}
const inventory = (page: Page) => page.getByRole("region", { name: "AI inventory", exact: true });
const row = (page: Page, key: string) => inventory(page).locator(`[data-inventory-key="${key}"]`);

test("the main screen answers what AI, where, on what evidence, and with which identity", async ({ page }) => {
  await setup(page); await page.goto("/?layout=list");
  const claude = row(page, "claude-mbp017");
  await expect(claude).toContainText("Claude");
  await expect(claude).toContainText("AI apps · MBP-017");
  await expect(claude).toContainText("Installed; execution unknown");
  await expect(claude).toContainText("Reported by Jamf");
  await expect(claude).toContainText("Bob");
  await expect(claude).toContainText("Assigned device owner, not a proven user");
  await expect(page.getByRole("region", { name: "AI estate map" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Overview findings" })).toHaveCount(0);
  await expect(inventory(page).getByRole("status")).toHaveText("Showing 1–10 of 10 AI items");
});

test("distinct evidence keeps distinct conclusions and unknowns stay unknown", async ({ page }) => {
  await setup(page); await page.goto("/?layout=list");
  await expect(row(page, "openai-lap042")).toContainText("Network contact; destination contact, not necessarily an AI request");
  await expect(row(page, "openai-lap042")).toContainText("Action: Blocked");
  await expect(row(page, "openai-lap042")).toContainText("Reported by Zscaler, Palo Alto");
  await expect(row(page, "cursor-lap099")).toContainText("Process start reported; current liveness unknown");
  await expect(row(page, "cursor-lap099")).toContainText("Reported process account");
  await expect(row(page, "support-agentcore")).toContainText("Configured; execution not established");
  await expect(row(page, "support-agentcore")).toContainText("Not reported");
  await expect(row(page, "gemini-workspace")).toContainText("Access granted; device and use not established");
  await expect(row(page, "gemini-workspace")).toContainText("Grant subject, not a proven user");
  await expect(row(page, "dns-address")).toContainText("Unidentified source · 10.1.2.3");
  await expect(row(page, "dns-address")).toContainText("DNS lookup; a lookup only");
  await expect(row(page, "shared-ws")).toContainText("2 associated identities");
  await expect(row(page, "claude-mbp018")).toContainText("No longer reported; last reported installed");
  await expect(inventory(page)).not.toContainText(/\bRunning\b/);
});

test("the drawer explains the evidence chain, identity basis, timeline and missing creator", async ({ page }) => {
  await setup(page); await page.goto("/?layout=list");
  const open = row(page, "claude-mbp017").getByRole("button", { name: "Claude", exact: true });
  await open.click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByRole("heading", { name: "Claude" })).toBeVisible();
  await expect(drawer).toContainText("Jamf reports installed on MBP-017");
  await expect(drawer).toContainText("Bob is associated with MBP-017 as its assigned device owner according to Intune.");
  await expect(drawer).toContainText("An owner, a user who consented or a seat assignee is an association, not proof that the person used this AI.");
  await expect(drawer).toContainText("First observed is the earliest retained evidence, not the creation time.");
  await drawer.getByText("Created or provisioned by").click();
  await expect(drawer).toContainText("Not reported by any connected source.");
  await expect(drawer).toContainText("Neutral inventory: no sanction decision applies here.");
  await page.keyboard.press("Escape");
  await expect(drawer).toHaveCount(0);
  await expect(open).toBeFocused();
});

test("rows open from the keyboard and source events are one click from the evidence", async ({ page }) => {
  await setup(page); await page.goto("/?layout=list");
  const open = row(page, "openai-lap042").getByRole("button", { name: "OpenAI API", exact: true });
  await open.focus(); await page.keyboard.press("Enter");
  const drawer = page.getByRole("dialog");
  await expect(drawer).toContainText("latest reported action: Blocked");
  await drawer.getByRole("button", { name: "Show source event" }).first().click();
  await expect(drawer).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Overview findings" })).toBeVisible();
  await expect(page.getByRole("textbox", { name: "Search events" })).toHaveValue("openai-lap042-event");
  await expect(page).toHaveURL(/#findings$/);
});

test("pages come from the server with exact totals and no client-side merging", async ({ page }) => {
  const requests = await setup(page, { items: [...inventoryItems(), ...fillerItems(55)] });
  await page.goto("/?layout=list");
  await expect(inventory(page).getByRole("status")).toHaveText("Showing 1–50 of 65 AI items");
  await inventory(page).getByRole("button", { name: "Next page" }).click();
  await expect(inventory(page).getByRole("status")).toHaveText("Showing 51–65 of 65 AI items");
  expect(requests.at(-1)?.get("cursor")).toBe("50");
  await expect(inventory(page).locator("[data-inventory-key]")).toHaveCount(15);
  await inventory(page).getByRole("button", { name: "Previous page" }).click();
  await expect(inventory(page).getByRole("status")).toHaveText("Showing 1–50 of 65 AI items");
  await expect(inventory(page).getByRole("button", { name: "Previous page" })).toBeDisabled();
});

test("search and filters are server queries, visible as chips and kept in the URL", async ({ page }) => {
  const requests = await setup(page); await page.goto("/?layout=list");
  await page.getByRole("textbox", { name: "Search AI inventory" }).fill("alice");
  await expect(inventory(page).getByRole("status")).toHaveText("Showing 1–1 of 1 AI item");
  expect(requests.at(-1)?.get("q")).toBe("alice");
  await page.getByRole("button", { name: /^Filters/ }).click();
  const more = page.getByRole("group", { name: "More filters" });
  await more.getByRole("button", { name: "Surface", exact: true }).click();
  await page.getByRole("option", { name: /Browsers/ }).click();
  await expect.poll(() => requests.at(-1)?.get("category")).toBe("browser");
  await more.getByRole("button", { name: "Surface", exact: true }).click();
  await more.getByRole("button", { name: "Activity window" }).click();
  await page.getByRole("option", { name: "Last 7 days" }).click();
  await expect.poll(() => requests.at(-1)?.get("window_days")).toBe("7");
  await expect(page.getByLabel("Active filters")).toContainText("Search: alice");
  await expect(page.getByLabel("Active filters")).toContainText("Activity: last 7 days");
  await expect(page).toHaveURL(/q=alice/); await expect(page).toHaveURL(/category=browser/); await expect(page).toHaveURL(/window=7/);
  await page.reload();
  await expect(page.getByRole("textbox", { name: "Search AI inventory" })).toHaveValue("alice");
  await page.getByRole("button", { name: "Remove filter Search: alice" }).click();
  await expect(page).not.toHaveURL(/q=alice/);
});

test("failures are errors, not an empty estate, and empty results say what they mean", async ({ page }) => {
  await setup(page, { fail: true }); await page.goto("/?layout=list");
  await expect(inventory(page).getByRole("alert")).toContainText("A failed request is not an empty inventory");
  await expect(inventory(page)).not.toContainText("No AI evidence");
  await page.unrouteAll();
  await setup(page, { items: [] }); await page.goto("/?layout=list");
  // With nothing found there is nothing to chart or list: an administrator sees the two ways to begin.
  await expect(page.getByRole("heading", { name: "Scan your computer to see its AI" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Explore Tally with evaluation data" })).toBeVisible();
  await expect(inventory(page)).toHaveCount(0);
  await setup(page); await page.goto("/?layout=list&q=nothing-matches");
  await expect(inventory(page)).toContainText("No AI matches these filters.");
});

test("the map is the default view, shows the estate top-down from backend counts and opens items", async ({ page }) => {
  await setup(page); await page.goto("/");
  const map = page.getByRole("region", { name: "AI estate map" });
  await expect(map.getByRole("button", { name: /^AI estate\. 10 AI items · 1 unsanctioned · 1 awaiting decision/ })).toBeVisible();
  await expect(page.getByRole("group", { name: "Overview view" }).getByRole("button", { name: "Map" })).toHaveAttribute("aria-pressed", "true");
  await expect(inventory(page)).toHaveCount(0);
  await map.getByRole("button", { name: "Expand all branches" }).click();
  await map.getByRole("button", { name: "Fit estate to canvas" }).click();
  await map.getByRole("button", { name: /^Cursor\. Process start reported/ }).click();
  await map.getByRole("button", { name: "Center on selection" }).click();
  await map.getByRole("button", { name: "Details for Cursor" }).click();
  await expect(page.getByRole("dialog").getByRole("heading", { name: "Cursor" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(map.getByRole("button", { name: /^OpenAI API\. Network contact · Awaiting decision/ })).toBeVisible();
  await page.getByRole("group", { name: "Overview view" }).getByRole("button", { name: "List" }).click();
  await expect(inventory(page).getByRole("status")).toHaveText("Showing 1–10 of 10 AI items");
  await expect(page).toHaveURL(/layout=list/);
});

test("long map branches show five cards and a search card that brings any other onto the map", async ({ page }) => {
  await setup(page, { items: [...inventoryItems(), ...fillerItems(14)] }); await page.goto("/");
  const map = page.getByRole("region", { name: "AI estate map" });
  await map.getByRole("button", { name: "Expand all branches" }).click();
  await expect(map.getByRole("button", { name: /^Device · DEV-000\./ })).toBeVisible();
  await expect(map.getByRole("button", { name: /^Device · DEV-012\./ })).toHaveCount(0);
  await map.getByRole("button", { name: /^Search all \d+ locations/ }).click();
  const finder = page.getByRole("dialog", { name: "Search locations" });
  await finder.getByRole("textbox").fill("DEV-012");
  await finder.getByRole("button", { name: /DEV-012/ }).click();
  await expect(map.getByRole("button", { name: /^Device · DEV-012\./ })).toBeVisible();
});

test("the map keeps surfaces in its map overview drawer instead of a chip row, and they filter", async ({ page }) => {
  const requests = await setup(page); await page.goto("/");
  await expect(page.getByRole("group", { name: "Surface", exact: true })).toHaveCount(0);
  const map = page.getByRole("region", { name: "AI estate map" });
  await map.getByRole("button", { name: "Show map overview" }).focus();
  const surfaces = map.getByRole("group", { name: "Surfaces" });
  await expect(surfaces.getByRole("button", { name: /^All surfaces/ })).toHaveAttribute("aria-pressed", "true");
  await expect(surfaces.getByRole("button")).toHaveText([/^All surfaces/, /^Coding agents/, /^MCP servers/, /^Browsers/, /^Framework agents/, /^AI apps/]);
  await surfaces.getByRole("button", { name: /^Browsers/ }).click();
  await expect.poll(() => requests.at(-1)?.get("category")).toBe("browser");
  await map.getByRole("button", { name: "Show map overview" }).focus();
  await expect(surfaces.getByRole("button", { name: /^Browsers/ })).toHaveAttribute("aria-pressed", "true");
  await page.getByRole("group", { name: "Overview view" }).getByRole("button", { name: "List" }).click();
  await page.getByRole("button", { name: /^Filters/ }).click();
  await expect(page.getByRole("group", { name: "More filters" }).getByRole("button", { name: "Surface", exact: true })).toContainText("Browsers");
});

test("the map overview fits the screen on arrival: compact one-row top, no page scroll", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 800 });
  await setup(page); await page.goto("/");
  const map = page.getByRole("region", { name: "AI estate map" });
  await expect(map).toBeVisible();
  await expect(page.getByText(/^Which AI is detected/)).toHaveCount(0);
  const box = await map.boundingBox();
  expect(box!.y + box!.height).toBeLessThanOrEqual(800);
  expect(box!.height).toBeGreaterThan(500);
  expect(await page.evaluate(() => { const main = document.querySelector("main")!; return main.scrollHeight <= main.clientHeight + 1; })).toBe(true);
  const top = await page.getByRole("group", { name: "Overview view" }).boundingBox();
  expect(top!.y + top!.height).toBeLessThan(box!.y);
  expect(box!.y).toBeLessThan(170);
});

test("a map branch opens a details panel with its breakdown and a contents rail", async ({ page }) => {
  await setup(page); await page.goto("/");
  const map = page.getByRole("region", { name: "AI estate map" });
  await map.getByRole("button", { name: /^AI estate\./ }).click();
  await map.getByRole("button", { name: /^AI estate\./ }).click();
  await map.getByRole("button", { name: "Details for AI estate" }).click();
  const panel = page.getByRole("dialog", { name: "AI estate details" });
  await expect(panel.getByRole("heading", { name: "Decisions" })).toBeVisible();
  await expect(panel.getByRole("heading", { name: "By surface" })).toBeVisible();
  const rail = panel.getByRole("navigation", { name: "Sections" });
  await rail.getByRole("button", { name: "Evidence" }).click();
  await expect(rail.getByRole("button", { name: "Evidence" })).toHaveAttribute("aria-current", "true");
  await panel.getByRole("button", { name: /^Cursor/ }).click();
  await expect(page.getByRole("dialog").getByRole("heading", { name: "Cursor" })).toBeVisible();
});

test("an AI node follows the same select-then-Details pattern, and both panels share a width and a reliable contents rail", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await setup(page); await page.goto("/");
  const map = page.getByRole("region", { name: "AI estate map" });
  await map.getByRole("button", { name: "Expand all branches" }).click();
  await map.getByRole("button", { name: /^Cursor\. Process start reported/ }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await map.getByRole("button", { name: "Details for Cursor" }).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByRole("heading", { name: "Cursor" })).toBeVisible();
  await page.waitForTimeout(500);
  const itemWidth = (await drawer.boundingBox())!.width;
  const rail = drawer.getByRole("navigation", { name: "Sections" });
  await expect(rail).toBeVisible();
  // Even the last, shortest section can be chosen and stays highlighted once the scroll settles.
  for (const title of ["Technical", "Timeline", "Review"]) {
    await rail.getByRole("button", { name: title, exact: true }).click();
    await page.waitForTimeout(1200);
    await expect(rail.getByRole("button", { name: title, exact: true })).toHaveAttribute("aria-current", "true");
  }
  await drawer.getByRole("heading", { name: "Cursor" }).hover();
  await page.mouse.wheel(0, -3000); await page.waitForTimeout(600);
  await expect(rail.getByRole("button", { name: "Overview", exact: true })).toHaveAttribute("aria-current", "true");
  await page.keyboard.press("Escape");
  // The map is one level deeper (surface, type, location), so bring the whole estate back into view first.
  await map.getByRole("button", { name: "Fit estate to canvas" }).click();
  await page.waitForTimeout(900);
  await map.getByRole("button", { name: /^AI estate\./ }).click();
  await map.getByRole("button", { name: /^AI estate\./ }).click();
  await map.getByRole("button", { name: "Details for AI estate" }).click();
  await page.waitForTimeout(500);
  expect(Math.abs((await page.getByRole("dialog", { name: "AI estate details" }).boundingBox())!.width - itemWidth)).toBeLessThan(2);
});

test("the show chips filter the map and list by authorization status", async ({ page }) => {
  const requests = await setup(page); await page.goto("/");
  const map = page.getByRole("region", { name: "AI estate map" });
  const chips = page.getByRole("group", { name: "Authorization status" });
  await expect(chips.getByRole("button", { name: /^All 10/ })).toHaveAttribute("aria-pressed", "true");
  await expect(chips.getByRole("button", { name: /^Sanctioned 0/ })).toBeVisible();
  await expect(chips.getByRole("button", { name: /^Unsanctioned 1/ })).toBeVisible();
  await chips.getByRole("button", { name: /^Awaiting decision 1/ }).click();
  await expect.poll(() => requests.at(-1)?.get("review")).toBe("authorization_queue");
  await expect(page).toHaveURL(/review=authorization_queue/);
  await expect(map.getByRole("button", { name: /^AI estate\. 1 AI item/ })).toBeVisible();
  await page.getByRole("group", { name: "Overview view" }).getByRole("button", { name: "List" }).click();
  await expect(row(page, "openai-lap042")).toContainText("Awaiting decision");
  await expect(inventory(page).getByRole("status")).toHaveText("Showing 1–1 of 1 AI item");
  // Neutral inventory takes no decision, so it is never shown as awaiting one or as unsanctioned.
  await chips.getByRole("button", { name: /^Awaiting decision/ }).click();
  await expect(row(page, "claude-mbp017")).not.toContainText(/Awaiting decision|Unsanctioned/);
  await page.goto("/?view=authorization");
  await expect(chips.getByRole("button", { name: /^Awaiting decision/ })).toHaveAttribute("aria-pressed", "true");
});

test("phones keep the inventory readable without horizontal scrolling", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await setup(page, { items: [...inventoryItems(), ...fillerItems(1).map(item => ({ ...item, name: "An exceptionally long AI application name that must wrap or truncate cleanly" }))] });
  await page.goto("/?layout=list");
  await expect(row(page, "claude-mbp017")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
  await row(page, "claude-mbp017").getByRole("button", { name: "Claude", exact: true }).click();
  const drawer = await page.getByRole("dialog").boundingBox();
  expect(drawer!.width).toBeLessThanOrEqual(390);
});

test("legacy finding links preserve the requested filter", async ({ page }) => {
  await setup(page); await page.goto("/findings?view=sanctioned");
  await expect(page).toHaveURL(/\/\?view=sanctioned#findings$/);
  await expect(page.getByRole("region", { name: "Overview findings" })).toBeVisible();
  await page.goto("/?layout=list&view=unsanctioned");
  await expect(page.getByLabel("Active filters")).toContainText("Unsanctioned");
  await expect(row(page, "context7")).toBeVisible();
  await expect(inventory(page).getByRole("status")).toHaveText("Showing 1–1 of 1 AI item");
});

test("the inventory and drawer pass automated accessibility checks", async ({ page }, info) => {
  await setup(page); await page.goto("/?layout=list");
  await expect(row(page, "claude-mbp017")).toBeVisible();
  const rules = ["label", "button-name", "list", "listitem", "heading-order", "color-contrast", "aria-allowed-attr", "aria-required-children", "nested-interactive"];
  const check = async (name: string) => {
    const results = await new AxeBuilder({ page }).withRules(rules).analyze();
    await info.attach(`${name}-axe.json`, { body: JSON.stringify(results, null, 2), contentType: "application/json" });
    expect(results.violations.map(v => ({ id: v.id, nodes: v.nodes.map(n => ({ target: n.target, summary: n.failureSummary })) }))).toEqual([]);
  };
  await check("inventory");
  await row(page, "claude-mbp017").getByRole("button", { name: "Claude", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("Evidence chain");
  await check("drawer");
});

test("an unrecognized server response is an error, not an empty estate", async ({ page }) => {
  await setup(page);
  await page.route("**/api/v1/tally/ai-inventory?**", route => route.fulfill({ json: { items: [] } }));
  await page.goto("/?layout=list");
  await expect(inventory(page).getByRole("alert")).toContainText("may not support the AI inventory yet");
  await expect(inventory(page)).not.toContainText("No AI evidence");
});

test("an app with many consent grants explains itself and pages its people instead of listing every record", async ({ page }) => {
  const items = inventoryItems();
  const gemini = items.find(item => item.key === "gemini-workspace")!;
  gemini.identity = { ...gemini.identity, summary: { kind: "multiple", label: "120 users who consented", detail: "Each consented to this app; consent is not proof of use" }, total: 120, roles: [{ role: "grant_subject", role_label: "users who consented", count: 120 }],
    associations: [{ label: "person000@example.test", role: "grant_subject", role_label: "user who consented", status: "observed", source: "Workspace OAuth", basis: "Reported as the grant subject.", valid_until: null, observation_id: null }] };
  await setup(page, { items });
  await page.route("**/api/v1/tally/ai-inventory/gemini-workspace?**", async route => {
    const detail = inventoryDetail("gemini-workspace", items)!;
    detail.evidence = [{ ...detail.evidence[0], count: 120, sentence: "Workspace OAuth reports 120 user grants (consent to this app) on Google Workspace · tenant corp. Device and use not established." }];
    detail.evidence_total = 121;
    detail.meaning = "Gemini is connected to Google Workspace · tenant corp, and 120 users have consented to let it access their account data (delegated OAuth permissions). Consent shows who connected the app, not who uses it or how often.";
    await route.fulfill({ json: detail });
  });
  await page.goto("/?layout=list");
  await row(page, "gemini-workspace").getByRole("button", { name: "Gemini", exact: true }).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer).toContainText("What this means");
  await expect(drawer).toContainText("Consent shows who connected the app, not who uses it");
  await expect(drawer).toContainText("Evidence chain (1 kind · 121 records)");
  await expect(drawer).toContainText("120 records");
  await expect(drawer).toContainText("120 users who consented");
  const people = drawer.getByRole("list", { name: "Associated identities" });
  await expect(people.getByRole("listitem")).toHaveCount(50);
  await drawer.getByRole("button", { name: /^Show 50 more/ }).click();
  await expect(people.getByRole("listitem")).toHaveCount(100);
  await drawer.getByRole("textbox", { name: "Search associated identities" }).fill("person11");
  await expect(drawer).toContainText("10 matching “person11”");
  await expect(people.getByRole("listitem")).toHaveCount(10);
});
