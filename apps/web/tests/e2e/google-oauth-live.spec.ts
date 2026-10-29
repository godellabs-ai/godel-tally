import { randomUUID } from "node:crypto";
import { expect, test } from "@playwright/test";
import { inventoryRows, openEvents } from "./live-evidence";

test("HTTP-collected Workspace grants persist without invented sign-ins or usage", async ({page,context,baseURL}) => {
  test.skip(process.env.TALLY_E2E_GOOGLE_LIVE !== "1", "Requires a disposable native HTTPS instance and the HTTP collector fixture");
  const source=process.env.TALLY_GOOGLE_E2E_SOURCE!;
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
  const inventory=await context.request.get("/api/v1/tally/estate?limit=2000");const owned=(await inventory.json()).records.filter((r:{detail:{connector_id:string}})=>r.detail.connector_id===source);expect(owned.length).toBeGreaterThan(0);expect(owned.every((r:{detail:{kind:string},sanctioned:unknown})=>["oauth_application","oauth_grant"].includes(r.detail.kind)&&r.sanctioned===null)).toBe(true);
  const rows=await inventoryRows(page,"Workspace OAuth","ChatGPT");await expect(rows.first()).toBeVisible();await expect(page.getByRole("region", { name: "AI inventory", exact: true }).getByRole("button", { name: "Unknown agent", exact: true })).toHaveCount(0);await openEvents(page);
  await page.getByRole("button",{name:`View event ${grant.observation_id}`,exact:true}).click();const dialog=page.getByRole("dialog");await expect(dialog).toContainText("OAuth evidence");await expect(dialog).toContainText("Grant subjects are not request actors");await expect(dialog).toContainText("drive.readonly");await expect(dialog).not.toContainText("AI service & destination");
  await page.screenshot({path:"/tmp/tally-oauth-browser/google-preview.png",fullPage:true});
});
