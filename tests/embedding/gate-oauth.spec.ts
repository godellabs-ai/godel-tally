import { expect, test } from "@playwright/test";

// Run inside Gate's web workspace against its actual UI, with explicit API fixtures.
// Gate's separate Rust embedding tests exercise its HTTP/RBAC and migration contracts.
test("Gate displays Tally OAuth consent without sanctions or invented runtime usage", async ({ page }) => {
  const permissions = ["inventory:read", "ai_registry:write", "connectors:read"];
  const token = `fixture.${Buffer.from(JSON.stringify({ permissions, exp: 4102444800 })).toString("base64url")}.fixture`;
  await page.addInitScript(({ token }) => {
    localStorage.setItem("auth_token", token);
    localStorage.setItem("auth_user", JSON.stringify({ id: "fixture", email: "operator@example.test", roleName: "analyst", firstName: "Inventory", lastName: "Operator", isActive: true }));
  }, { token });
  const at = "2026-10-28T10:00:00Z";
  let state = "reported_present";
  const oauth = { provider: "entra", tenant_id: "tenant-a", dataset: "delegated_grants", scope_key: "scope", entity_key: "grant", application_key: "app", parent_application: null,
    application: { source_id: "sp-one", client_id: "client-one", name: "ChatGPT", publisher: "OpenAI", enabled: true, signature_id: "openai", signature_version: "2026-10-28.1", match_basis: "source_reported_name" },
    evidence: { type: "grant", source_id: "grant-one", principal: { kind: "user", source_id: "user-one", identity: { email: "owner@example.test" } }, resource_id: "resource-one", permissions: ["Files.Read", "User.Read"], revoked_at: null } };
  const consent = { id: "consent", record_type: "node", first_seen: Date.parse(at), last_seen: Date.parse(at), sanctioned: null,
    detail: { kind: "oauth_grant", name: "ChatGPT consent", state: "reported_present", hostname: null, platform: null, confidence: "source_reported", basis: "Source-reported consent; AI usage is not implied", connector_id: "entra", connector_type: "entra_oauth_v1", observation_id: "event", registry_entry_id: null, source: null, target: null, oauth } };
  const native = {...consent,id:"native",detail:{...consent.detail,kind:"identity_application",name:"Claude SAML",oauth:{...oauth,dataset:"application_registrations",application:{...oauth.application,name:"Claude",client_id:null,protocol:"saml2"},evidence:{type:"application"}}}};
  const metadata = {...consent,id:"token",detail:{...consent.detail,kind:"oauth_token",name:"ChatGPT token metadata",oauth:{...oauth,provider:"okta",dataset:"refresh_tokens",evidence:{type:"token_metadata",source_id:"token",principal:oauth.evidence.principal,permissions:["openid"],issuer:"https://fixture.okta.com/oauth2/default",created_at:at,expires_at:at,reported_status:"active"}}}};
  await page.route("**/api/v1/**", route => {
    const path = new URL(route.request().url()).pathname;
    const json = path === "/api/v1/registration" ? { registered: true }
      : path === "/api/v1/tally/estate-map" ? { records: [consent,native,metadata].map(record=>({...record,oauth_context:{state:record.id === "token" ? "token_expired" : state,collection_status:"access_denied",last_attempt:at,last_complete:at,as_of:at,pages:2,examined:1000,matched:830}})), next_cursor: null, coverage: { scope: "OAuth inventory", limits: [] } }
      : path === "/api/v1/events/flow" ? { paths: [], events: 0, verdicts: [], truncated: false }
      : path === "/api/v1/inventory" ? { agents: [], mcp_servers: [], repos: [], providers: [] }
      : path === "/api/v1/agent-registry" || path === "/api/v1/tally/registry/providers" ? []
      : path === "/api/v1/tally/findings" ? { sanctioned: [], unsanctioned: [], authorization_queue: [] }
      : path === "/api/v1/tally/findings/mcp/counts" ? { sanctioned: 0, unsanctioned: 0, authorization_queue: 0 }
      : path === "/api/v1/tally/connectors" ? { items: [], jobs: [] }
      : { items: [], next: null };
    return route.fulfill({ json });
  });
  const errors: string[] = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.goto("/overview");
  await page.getByRole("button", { name: /Tally discovery/ }).click();
  const assets = page.getByRole("region", { name: "Discovered assets", exact: true });
  const row = assets.getByRole("row").filter({ hasText: "ChatGPT consent" });
  await expect(row).toContainText("OAuth grant");
  await expect(row).toContainText("Reported present");
  await assets.getByLabel("Inventory status").selectOption("Reported present");
  await expect(row).toBeVisible();
  await row.getByRole("button", { name: "ChatGPT consent", exact: true }).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer).toContainText("Access denied");
  await expect(drawer).toContainText("Grant subjects are not request actors");
  await expect(drawer).toContainText("owner@example.test");
  await expect(drawer).toContainText("2026-10-28.1");
  await expect(drawer).toContainText("Files.Read");
  await expect(drawer).toContainText("Pages collected");
  await expect(drawer).toContainText("1000");
  await expect(drawer).toContainText("Not reported");
  await expect(drawer.getByRole("button", { name: /^(Sanction|Unsanction|Use source policy)$/ })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await assets.getByLabel("Inventory status").selectOption("");
  state = "no_longer_reported";
  await page.getByLabel("Refresh overview").click();
  await expect(row).toContainText("No longer reported");
  await expect(page.getByRole("region", { name: "Overview event flow", exact: true })).not.toContainText("ChatGPT consent");
  await assets.getByRole("button",{name:"Claude SAML",exact:true}).click();await expect(drawer).toContainText("Application evidence");await expect(drawer).toContainText("SAML 2.0");await expect(drawer.getByText("Client ID",{exact:true})).toHaveCount(0);await page.keyboard.press("Escape");
  await assets.getByRole("button",{name:"ChatGPT token metadata",exact:true}).click();await expect(drawer).toContainText("Token expired");await expect(drawer).toContainText("Token subject (not actor)");await expect(drawer).toContainText("Token expires");await expect(drawer.getByRole("button",{name:/^(Sanction|Unsanction|Use source policy)$/})).toHaveCount(0);
  expect(errors).toEqual([]);
});
