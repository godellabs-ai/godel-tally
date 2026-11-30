import { expect, test, type Page } from "@playwright/test";
import type { EventStreamResponse } from "../../lib/event-stream";
import { inventoryItems, inventoryPage } from "../fixtures/ai-inventory";
import type { InventoryItem } from "../../lib/ai-inventory";

const oauthItem = (extra: Partial<InventoryItem>): InventoryItem => ({ ...inventoryItems()[5], key: "chatgpt-oauth", name: "ChatGPT", ...extra });

async function authorizeFixture(page: Page) {
  const baseURL=test.info().project.use.baseURL!;
  if (process.env.TALLY_OAUTH_E2E_EMAIL && process.env.TALLY_OAUTH_E2E_PASSWORD) {
    const response=await page.context().request.post(`${baseURL}/api/v1/auth/login`,{headers:{Origin:new URL(baseURL).origin},data:{email:process.env.TALLY_OAUTH_E2E_EMAIL,password:process.env.TALLY_OAUTH_E2E_PASSWORD}});
    expect(response.ok(),await response.text()).toBe(true);
  } else if (!process.env.TALLY_E2E_STORAGE_STATE) {
    await page.context().addCookies([{name:"tally_session",value:"oauth-fixture",url:baseURL}]);
  }
}

test("OAuth consent and coverage appear without invented AI requests or actors", async ({ page }) => {
  const at = "2026-10-28T10:00:00Z", id = "00000000-0000-0000-0000-000000000010";
  const data: EventStreamResponse = {
    items: [{observation_id:id,observed_at:at,received_at:at,kind:"oauth_inventory",connector:{instance_id:"entra",connector_type:"entra_oauth_v1"},oauth:{provider:"entra",tenant_id:"tenant-one",dataset:"delegated_grants",scope_key:"scope",entity_key:"grant",application_key:"client",parent_application:null,application:{source_id:"app-id",client_id:"client-id",name:"ChatGPT",publisher:"OpenAI",enabled:true,signature_id:"openai",signature_version:"2026-10-28.1",match_basis:"source_reported_name"},evidence:{type:"grant",source_id:"grant-one",principal:{kind:"user",source_id:"user-one",identity:{email:"person@example.test"}},resource_id:"resource-one",permissions:["Files.Read","User.Read"],revoked_at:null}}}],
    total:1,page:1,page_size:100,total_pages:1,snapshot:Date.parse(at),findings:[],sources:[{connector_id:"entra",label:"Corporate Entra"}],oauth_states:{[id]:{state:"reported_present",collection_status:"access_denied",last_attempt:at,last_complete:at,window_start:null,window_end:null,parent_state:"reported_present",as_of:at}},
  };
  await authorizeFixture(page);
  await page.route("**/api/v1/auth/**",route=>route.fulfill({json:{user:{id:"test",role:"admin",email:"admin@example.test"}}}));
  const consent=oauthItem({});
  await page.route("**/api/v1/tally/**",route=>new URL(route.request().url()).pathname.endsWith("/ai-inventory")?route.fulfill({json:inventoryPage(new URL(route.request().url()).searchParams,[consent])}):route.fulfill({json:new URL(route.request().url()).pathname.endsWith("/event-stream")?data:new URL(route.request().url()).pathname.endsWith("/connectors")?{items:[{connector_instance_id:"entra",display_name:"Corporate Entra",health:"healthy",last_success_at:at}],jobs:[],oauth_coverage:[{connector_instance_id:"entra",dataset:"delegated_grants",scopes:1,complete:0,access_denied:1,incomplete:0,not_collected:0,unsupported:0,stale:0,examined:0,matched:0,last_attempt:at,last_complete:at}]}:{items:[]}}));
  await page.goto("/?layout=list");
  const row=page.getByRole("region",{name:"AI inventory",exact:true}).locator('[data-inventory-key="chatgpt-oauth"]');
  await expect(row).toContainText("Access granted; device and use not established");
  await expect(row).toContainText("Grant subject, not a proven user");
  await expect(row).not.toContainText(/Request observed|Running/);
  await page.getByLabel("Data freshness details").click();await expect(page.getByRole("region",{name:"Data freshness",exact:true})).toContainText("Denied: 1");
  await page.getByRole("button",{name:"Events",exact:true}).click();
  await page.getByRole("button",{name:`View event ${id}`,exact:true}).click();
  const dialog=page.getByRole("dialog");await expect(dialog).toContainText("Grant subjects are not request actors");await expect(dialog).toContainText("Files.Read");await expect(dialog).toContainText("person@example.test");await expect(dialog).toContainText("Access denied");await expect(dialog.getByRole("button",{name:/Sanction/})).toHaveCount(0);
});

test("paged collection progress shows pending scopes without inventing map applications", async ({page}) => {
  const at="2026-10-28T10:00:00Z",id="00000000-0000-0000-0000-000000000020";
  const oauth={provider:"okta",tenant_id:"https://fixture.okta.com",dataset:"application_registrations",scope_key:"scope",entity_key:"app",application_key:"client",parent_application:null,collection_run_id:"run",application:{source_id:"app",client_id:"client",name:"ChatGPT",publisher:null,enabled:true,signature_id:"openai",signature_version:"fixture",match_basis:"source_reported_name"},evidence:{type:"application" as const}};
  const base={observed_at:at,received_at:at,kind:"oauth_inventory",connector:{instance_id:"source",connector_type:"okta_oauth_v1"}};
  const data={items:[{...base,observation_id:id,oauth},{...base,observation_id:"page",oauth:{...oauth,entity_key:null,application_key:null,application:null,evidence:{type:"snapshot_page",page_number:1,final_page:false,snapshot:{status:"complete",examined:500}}}},{...base,observation_id:"progress",oauth:{...oauth,dataset:"collection_progress",entity_key:null,application_key:null,application:null,evidence:{type:"collection_progress",status:"running",scope_pages:1}}}],total:3,page:1,page_size:100,total_pages:1,snapshot:Date.parse(at),findings:[],sources:[{connector_id:"source",label:"Corporate Okta"}],oauth_states:{[id]:{state:"collection_in_progress",collection_status:"collecting",last_attempt:at,last_complete:null,scope_role:"tenant",pages:2,examined:1000,matched:830,as_of:at}}};
  await authorizeFixture(page);
  await page.route("**/api/v1/auth/**",route=>route.fulfill({json:{user:{id:"test",role:"admin",email:"admin@example.test"}}}));
  const pending=oauthItem({state:{value:"configured",label:"Configured",summary:"Configured; execution not established (incomplete coverage)",activity:false},lifecycle:{value:"incomplete",label:"Incomplete coverage",source_state:"collection_in_progress"}});
  await page.route("**/api/v1/tally/**",route=>new URL(route.request().url()).pathname.endsWith("/ai-inventory")?route.fulfill({json:inventoryPage(new URL(route.request().url()).searchParams,[pending])}):route.fulfill({json:new URL(route.request().url()).pathname.endsWith("/event-stream")?data:new URL(route.request().url()).pathname.endsWith("/connectors")?{items:[{connector_instance_id:"source",display_name:"Corporate Okta",health:"healthy",last_success_at:at}],jobs:[],oauth_runs:[{connector_instance_id:"source",run_id:"run",provider:"okta",status:"running",started_at:at,updated_at:at,pages:2,scopes:1,complete_scopes:0,failed_scopes:0,examined:1000,matched:830}],oauth_coverage:[{connector_instance_id:"source",dataset:"application_registrations",scopes:1,complete:0,collecting:1,pages:2,access_denied:0,incomplete:0,not_collected:0,unsupported:0,stale:0,examined:1000,matched:830,last_attempt:at,last_complete:null}]}:{items:[]}}));
  await page.goto("/?layout=list");
  const row=page.getByRole("region",{name:"AI inventory",exact:true}).locator('[data-inventory-key="chatgpt-oauth"]');
  await expect(row).toContainText("Incomplete coverage");
  await expect(page.getByRole("region",{name:"AI inventory",exact:true}).locator("[data-inventory-key]")).toHaveCount(1);
  await page.getByLabel("Data freshness details").click();const progress=page.getByLabel("Application collection progress");await expect(progress).toContainText("Corporate Okta · Running");await expect(progress).toContainText("2 pages collected");await expect(progress).toContainText("0/1 scopes complete");await expect(progress).toContainText("1000 records examined; 830 matching records");await expect(page.getByRole("region",{name:"Data freshness",exact:true})).toContainText("Collecting: 1");
  await page.getByRole("button",{name:"Events",exact:true}).click();
  await page.getByRole("button",{name:`View event ${id}`,exact:true}).click();const drawer=page.getByRole("dialog");await expect(drawer).toContainText("Collection in progress");await expect(drawer).toContainText("Pages collected");await expect(drawer).toContainText("Not recorded");await expect(drawer.getByRole("button",{name:/Sanction/})).toHaveCount(0);
});
