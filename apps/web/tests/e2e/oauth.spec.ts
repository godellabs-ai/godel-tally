import { expect, test } from "@playwright/test";
import type { EventStreamResponse } from "../../lib/event-stream";

test("OAuth consent and coverage appear without invented AI requests or actors", async ({ page }) => {
  const at = "2026-10-28T10:00:00Z", id = "00000000-0000-0000-0000-000000000010";
  const data: EventStreamResponse = {
    items: [{observation_id:id,observed_at:at,received_at:at,kind:"oauth_inventory",connector:{instance_id:"entra",connector_type:"entra_oauth_v1"},oauth:{provider:"entra",tenant_id:"tenant-one",dataset:"delegated_grants",scope_key:"scope",entity_key:"grant",application_key:"client",parent_application:null,application:{source_id:"app-id",client_id:"client-id",name:"ChatGPT",publisher:"OpenAI",enabled:true,signature_id:"openai",signature_version:"2026-10-28.1",match_basis:"source_reported_name"},evidence:{type:"grant",source_id:"grant-one",principal:{kind:"user",source_id:"user-one",identity:{email:"person@example.test"}},resource_id:"resource-one",permissions:["Files.Read","User.Read"],revoked_at:null}}}],
    total:1,page:1,page_size:100,total_pages:1,snapshot:Date.parse(at),findings:[],sources:[{connector_id:"entra",label:"Corporate Entra"}],oauth_states:{[id]:{state:"reported_present",collection_status:"access_denied",last_attempt:at,last_complete:at,window_start:null,window_end:null,parent_state:"reported_present",as_of:at}},
  };
  await page.context().addCookies([{name:"tally_session",value:"oauth-fixture",url:test.info().project.use.baseURL!}]);
  await page.route("**/api/v1/auth/**",route=>route.fulfill({json:{user:{id:"test",role:"admin",email:"admin@example.test"}}}));
  await page.route("**/api/v1/tally/**",route=>route.fulfill({json:new URL(route.request().url()).pathname.endsWith("/event-stream")?data:new URL(route.request().url()).pathname.endsWith("/connectors")?{items:[{connector_instance_id:"entra",display_name:"Corporate Entra",health:"healthy",last_success_at:at}],jobs:[],oauth_coverage:[{connector_instance_id:"entra",dataset:"delegated_grants",scopes:1,complete:0,access_denied:1,incomplete:0,not_collected:0,unsupported:0,stale:0,examined:0,matched:0,last_attempt:at,last_complete:at}]}:{items:[]}}));
  await page.goto("/");
  await page.getByRole("textbox",{name:"Search loaded agent map"}).fill("ChatGPT");
  const map=page.getByRole("region",{name:"Agent estate map",exact:true});
  await expect(map.getByRole("button",{name:/^ChatGPT /})).toHaveAccessibleName(/Reported present/);
  await expect(map.getByRole("button",{name:/^Unknown agent /})).toHaveCount(0);
  await page.getByLabel("Data freshness details").click();await expect(page.getByRole("region",{name:"Data freshness",exact:true})).toContainText("Denied: 1");
  await page.getByRole("button",{name:`View event ${id}`,exact:true}).click();
  const dialog=page.getByRole("dialog");await expect(dialog).toContainText("Grant subjects are not request actors");await expect(dialog).toContainText("Files.Read");await expect(dialog).toContainText("person@example.test");await expect(dialog).toContainText("Access denied");await expect(dialog.getByRole("button",{name:/Sanction/})).toHaveCount(0);
});
