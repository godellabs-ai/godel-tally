import { expect, test } from "@playwright/test";
import type { EventStreamResponse } from "../../lib/event-stream";

test("MDM installation evidence and incomplete coverage are visible without invented usage", async ({ page }) => {
  const at = "2026-10-28T10:00:00Z";
  const id = "00000000-0000-0000-0000-000000000001";
  const response: EventStreamResponse = {
    items: [{ observation_id: id, observed_at: at, received_at: at, kind: "software_inventory", connector: { instance_id: "mdm", connector_type: "intune_inventory_v1" }, actor: { hostname: "mdm-laptop", device_key: "native-device" }, inventory: { device_key_kind: "source_native" }, software: { key: "software-key", source_id: "app-1", name: "Cursor", version: "1.0", publisher: "Anysphere", bundle_id: null, signature_id: "cursor", signature_version: "2026-10-28.1", match_basis: "application_name", reported_at: null } }],
    total: 1, page: 1, page_size: 100, total_pages: 1, snapshot: Date.parse(at), findings: [], sources: [{ connector_id: "mdm", label: "Corporate Intune" }],
    software_states: { [id]: { state: "reported_installed", collection_status: "access_denied", last_attempt: at, last_complete: at, as_of: at } },
    identities: { [id]: { device: { device_id: "canonical-device", hostname: "mdm-laptop", status: "observed", reason: "Stable source device identity", evidence: [], rule: "fixture" }, related_users: [], request_actor_inferred: false } },
  };
  await page.context().addCookies([{ name: "tally_session", value: "software-test", url: test.info().project.use.baseURL! }]);
  await page.route("**/api/v1/auth/**", route => route.fulfill({ json: { user: { id: "test", role: "admin", email: "test@example.test" } } }));
  await page.route("**/api/v1/tally/**", route => {
    const path = new URL(route.request().url()).pathname;
    return route.fulfill({ json: path.endsWith("/event-stream") ? response : path.endsWith("/connectors") ? {
      items: [{ connector_instance_id: "mdm", display_name: "Corporate Intune", health: "healthy", last_success_at: at }], jobs: [],
      software_coverage: [{ connector_instance_id: "mdm", devices: 1, complete: 0, access_denied: 1, incomplete: 0, not_collected: 0, unsupported: 0, stale: 0, last_device_snapshot: at }],
    } : { items: [] } });
  });
  await page.goto("/");
  await page.getByRole("textbox", { name: "Search loaded agent map" }).fill("Cursor");
  const map = page.getByRole("region", { name: "Agent estate map", exact: true });
  await expect(map.getByRole("button", { name: /^Cursor / })).toHaveAccessibleName(/Reported installed/);
  await expect(map.getByRole("button", { name: /^Unknown agent / })).toHaveCount(0);
  await page.getByLabel("Data freshness details").click();
  await expect(page.getByRole("region", { name: "Data freshness", exact: true })).toContainText("Access denied: 1");
  await page.getByRole("button", { name: `View event ${id}`, exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Installed software");
  await expect(dialog).toContainText("does not establish execution");
  await expect(dialog).toContainText("Access denied");
  await expect(dialog).toContainText("Not supplied by source");
  await expect(dialog).toContainText("2026-10-28.1");
});
