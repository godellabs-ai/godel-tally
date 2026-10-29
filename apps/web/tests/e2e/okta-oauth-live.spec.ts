import { randomUUID } from "node:crypto";
import { expect, test } from "@playwright/test";
import { inventoryRows, openEvents } from "./live-evidence";

test("HTTP-collected Okta applications and tokens retain distinct evidence", async ({page,context,baseURL}) => {
  test.skip(process.env.TALLY_E2E_OKTA_LIVE !== "1", "Requires a disposable native HTTPS instance and the HTTP collector fixture");
  const source=process.env.TALLY_OKTA_E2E_SOURCE!;
  expect(source).toBeTruthy();expect(baseURL).toMatch(/^https:/);
  const email=process.env.TALLY_OAUTH_E2E_EMAIL ?? `oauth-${randomUUID()}@example.test`;
  const password=process.env.TALLY_OAUTH_E2E_PASSWORD ?? `fixture-${randomUUID()}`;
  await context.clearCookies();
  const status=await context.request.get("/api/v1/auth/status");const register=(await status.json()).first_user_registration_open;
  await page.goto("/signin");
  if(register){await page.getByLabel("First name",{exact:true}).fill("OAuth");await page.getByLabel("Last name",{exact:true}).fill("Preview");}
  await page.getByLabel("Email",{exact:true}).fill(email);await page.getByLabel("Password",{exact:true}).fill(password);
  await page.getByRole("button",{name:register?"Create account":"Sign in",exact:true}).click();await expect(page).toHaveURL(`${baseURL}/`);
  const events=await context.request.get(`/api/v1/tally/event-stream?connector_id=${source}&page_size=100`);expect(events.ok(),await events.text()).toBe(true);const data=await events.json();
  expect(data.findings).toEqual([]);expect(data.items.some((e:{kind:string})=>e.kind==="oauth_sign_in")).toBe(false);
  const grant=data.items.find((e:{oauth:{evidence:{type:string;principal?:{kind:string}}}})=>e.oauth?.evidence.type==="grant"&&e.oauth.evidence.principal?.kind==="user");expect(grant.actor?.identity).toBeUndefined();
  const queue=await context.request.get(`/api/v1/tally/event-stream?connector_id=${source}&status=authorization_queue`);expect((await queue.json()).total).toBe(0);
  const inventory=await context.request.get("/api/v1/tally/estate?limit=2000");const owned=(await inventory.json()).records.filter((r:{detail:{connector_id:string}})=>r.detail.connector_id===source);expect(owned.length).toBeGreaterThan(0);expect(owned.every((r:{detail:{kind:string},sanctioned:unknown})=>["oauth_application","identity_application","oauth_grant","oauth_token"].includes(r.detail.kind)&&r.sanctioned===null)).toBe(true);
  const connectors=await context.request.get("/api/v1/tally/connectors");const runs=(await connectors.json()).oauth_runs;expect(runs.find((run:{connector_instance_id:string})=>run.connector_instance_id===source).status).toBe("complete");
  await page.getByLabel("Data freshness details").click();await expect(page.getByRole("region",{name:"Data freshness",exact:true})).toContainText("pages collected");
  const rows=await inventoryRows(page,"Okta applications","ChatGPT");await expect(rows.first()).toBeVisible();await expect(page.getByRole("region", { name: "AI inventory", exact: true }).getByRole("button", { name: "Unknown agent", exact: true })).toHaveCount(0);await openEvents(page);
  await page.getByRole("button",{name:`View event ${grant.observation_id}`,exact:true}).click();const dialog=page.getByRole("dialog");await expect(dialog).toContainText("OAuth evidence");await expect(dialog).toContainText("Grant subjects are not request actors");await expect(dialog).toContainText("openid");await expect(dialog).not.toContainText("AI service & destination");
  await dialog.getByRole("button",{name:"Close",exact:true}).click();
  const native=data.items.find((e:{oauth:{application?:{client_id:string|null;protocol?:string};evidence:{type:string}}})=>e.oauth?.evidence.type==="application" && e.oauth.application?.protocol==="saml2");expect(native.oauth.application.client_id).toBeNull();
  await page.getByRole("button",{name:`View event ${native.observation_id}`,exact:true}).click();await expect(dialog).toContainText("Application evidence");await expect(dialog).toContainText("SAML 2.0");await expect(dialog).toContainText("Identity application");await expect(dialog.getByText("OAuth application",{exact:true})).toHaveCount(0);await expect(dialog.getByText("Client ID",{exact:true})).toHaveCount(0);
  await dialog.getByRole("button",{name:"Close",exact:true}).click();
  const token=data.items.find((e:{oauth:{evidence:{type:string}}})=>e.oauth?.evidence.type==="token_metadata");expect(token.actor?.identity).toBeUndefined();
  await page.getByRole("button",{name:`View event ${token.observation_id}`,exact:true}).click();await expect(dialog).toContainText("Token subject (not actor)");await expect(dialog).toContainText("Token expires");await expect(dialog).toContainText("user2");await expect(dialog).not.toContainText("SECRET-CANARY");await expect(dialog.getByRole("button",{name:/Sanction/})).toHaveCount(0);
  await page.screenshot({path:"/tmp/tally-oauth-browser/okta-preview.png",fullPage:true});
  await page.keyboard.press("Escape");await page.goto("/connectors");await page.getByRole("tab",{name:/Infrastructure discovery/}).click();await page.getByRole("heading",{name:"Okta application discovery",exact:true}).click();await expect(page.getByRole("dialog")).toContainText("okta.appGrants.read");

});
