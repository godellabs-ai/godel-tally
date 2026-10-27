import { expect, test, type Page } from "@playwright/test";
import { agentEstateFixture } from "../fixtures/agent-estate";
import { eventStreamFixture } from "../fixtures/event-stream";

async function setup(page: Page) {
 if (!process.env.TALLY_E2E_STORAGE_STATE) await page.context().addCookies([{name:"tally_session",value:"estate-test",url:test.info().project.use.baseURL!}]);
 await page.route("**/api/v1/auth/**",route=>route.fulfill({json:{user:{id:"estate-test",role:"admin",email:"estate@example.test"}}}));
 await page.route("**/api/v1/tally/**",route=>{const url=new URL(route.request().url());return route.fulfill({json:url.pathname.endsWith("/event-stream") ? url.searchParams.has("include_identity") ? agentEstateFixture(url.searchParams) : eventStreamFixture(url.searchParams) : {items:[]}});});
}
const map=(page:Page)=>page.getByRole("region",{name:"Agent estate map",exact:true});
const findings=(page:Page)=>page.getByRole("region",{name:"Overview findings",exact:true});
const node=(page:Page,label:string)=>map(page).getByRole("button",{name:new RegExp(`^${label} `)});

test("resource correlation shows an identity from another connector with its evidence", async ({page}) => {
 await setup(page);
 const data=agentEstateFixture(), cloud=data.items.find(event=>event.observation_id==="cloud-event")!;
 const correlated={...data.identities!["edr-event"],source_user_id:null,related_users:[],resource:{status:"correlated" as const,rule:"exact_resource_configuration:v1",reason:"Exact scoped resource ID; configuration association, not a request actor.",truncated:false,request_actor_inferred:false as const,candidates:[{identity:{subject_key:"role-id",source_subject:"code-review-runtime",authority:"cloud_iam"},role:"cloud_principal",connector_instance_id:"aws-inventory",connector:{instance_id:"aws-inventory",connector_type:"aws_bedrock_api"},observation_id:"inventory-evidence",observed_at:cloud.observed_at,valid_until:"2026-11-01T00:00:00Z",source:{type:"record_digest"}}]}};
 data.identities![cloud.observation_id]=correlated;
 await page.route("**/api/v1/tally/event-stream?**",route=>route.fulfill({json:new URL(route.request().url()).searchParams.has("include_identity")?data:eventStreamFixture()}));
 await page.goto("/");
 await page.getByRole("textbox",{name:"Search loaded agent map"}).fill("code-review-runtime");
 await expect(node(page,"code-review-runtime")).toHaveAccessibleName(/Correlated cloud principal/);
 await expect(node(page,"code-review-runtime")).toHaveAccessibleDescription(/not request actor/);
 await expect(map(page).locator('[data-agent-link="AWS → code-review-runtime"]')).toHaveCount(1);
 await expect(map(page).locator('[data-agent-link="code-review-runtime → Support assistant"]')).toHaveCount(1);
 await node(page,"code-review-runtime").click();
 await map(page).getByRole("button",{name:"Details for code-review-runtime"}).click();
 const evidence=page.getByRole("region",{name:"Resource identity correlation"});
 await expect(evidence).toContainText("Cloud principal · configuration association");
 await evidence.getByText("Correlation evidence",{exact:true}).click();
 await expect(evidence).toContainText("inventory-evidence");
 await expect(evidence).toContainText("aws-inventory");
});

test("standalone overview uses the sample's agent hierarchy with findings below",async({page})=>{
 await setup(page);await page.goto("/");
 await expect(map(page)).toBeVisible();
 for(const label of ["AI estate","Corp IT","Cloud","SaaS"]) await expect(node(page,label)).toBeVisible();
 await expect(page.getByRole("textbox",{name:"Search loaded agent map"})).toBeVisible();
 await expect(page.getByRole("region",{name:"Overview inventory"})).toHaveCount(0);
 await expect(page.getByRole("region",{name:"Overview event flow"})).toHaveCount(0);
 await expect(page.getByRole("button",{name:"Content",exact:true})).toHaveCount(0);
 await expect(findings(page).getByRole("table")).toBeVisible();
 await node(page,"Corp IT").click();
 await expect(map(page).getByText("alice@example.test",{exact:true})).toHaveCount(2);
 await node(page,"alice@example.test").filter({hasText:"Process account"}).press("Enter");
 await expect(node(page,"alice-macbook")).toBeVisible();
});
test("search reveals matching ancestors and details retain MDM association and exact event",async({page})=>{
 await setup(page);await page.goto("/");
 await page.getByRole("textbox",{name:"Search loaded agent map"}).fill("deepseek");
 await expect(node(page,"chat.deepseek.com")).toBeVisible();
 await expect(node(page,"alice@example.test")).toHaveAccessibleName(/Primary user · not request actor/);
 await expect(node(page,"Unknown agent")).toBeVisible();
 await node(page,"chat.deepseek.com").click();await map(page).getByRole("button",{name:"Details for chat.deepseek.com"}).click();
 const panel=page.getByRole("dialog");await expect(panel).toContainText("Related users from device evidence");
 await expect(panel).toContainText("Primary user · candidate association");await expect(panel).toContainText("Reported model");
 await panel.getByRole("button",{name:"Show in findings"}).click();
 await expect(findings(page).getByRole("textbox",{name:"Search events"})).toHaveValue("proxy-event");
});
test("MCP parent relationships and cloud configuration are visible without fabricated usage",async({page})=>{
 await setup(page);await page.goto("/");await map(page).getByRole("button",{name:"Expand all branches"}).click();
 await map(page).getByRole("button",{name:"Fit map"}).click();
 await expect(map(page).locator('[data-agent-link="Claude Code → GitHub MCP"]')).toHaveCount(1);
 await expect(node(page,"Support assistant")).toHaveAccessibleName(/Configured agent/);
 await node(page,"Support assistant").click();await map(page).getByRole("button",{name:"Details for Support assistant"}).click();
 await expect(page.getByRole("dialog")).toContainText("Configuration or discovery evidence");
});
test("platform nodes combine connectors and retain all source evidence",async({page})=>{
 await setup(page);await page.setViewportSize({width:1440,height:1000});
 const data=agentEstateFixture(),cloud=data.items.find(event=>event.observation_id==="cloud-event")!,saas=data.items.find(event=>event.observation_id==="saas-event")!;
 data.items=[
  {...cloud,connector:{instance_id:"aws-prod",connector_type:"aws_api"}},
  {...cloud,observation_id:"cloud-staging",connector:{instance_id:"aws-staging",connector_type:"aws_api"},cloud:{...cloud.cloud,account_key:"staging"}},
  {...saas,connector:{instance_id:"casb-file",connector_type:"casb_file"},agent:{...saas.agent,platform:"Google AI"}},
  {...saas,observation_id:"saas-api",connector:{instance_id:"casb-api",connector_type:"casb_api"},agent:{...saas.agent,platform:"Google AI"}},
 ];
 data.total=4;data.findings=[];data.identities={};
 data.sources=[{connector_id:"aws-prod",label:"AWS production"},{connector_id:"aws-staging",label:"AWS staging"},{connector_id:"casb-file",label:"CASB file import"},{connector_id:"casb-api",label:"CASB native API"}];
 await page.route("**/api/v1/tally/event-stream?**",route=>{
  const params=new URL(route.request().url()).searchParams;
  return route.fulfill({json:params.has("include_identity")?data:eventStreamFixture(params)});
 });
 await page.goto("/");await expect(page.getByText(/4 of 4 retained events loaded/)).toBeVisible();
 await map(page).getByRole("button",{name:"Expand all branches"}).click();
 await map(page).getByRole("button",{name:"Fit map"}).click();
 await expect(node(page,"AWS")).toHaveCount(1);await expect(node(page,"Google AI")).toHaveCount(1);
 await expect(node(page,"AWS")).toHaveAccessibleName("AWS Cloud platform");
 await expect(node(page,"Google AI")).toHaveAccessibleName("Google AI SaaS platform");
 await expect(map(page).locator('[data-agent-kind="workload"]')).toHaveCount(2);
 for(const [platform,labels] of [["AWS",["AWS production","AWS staging"]],["Google AI",["CASB file import","CASB native API"]]] as const){
  await node(page,platform).click();await map(page).getByRole("button",{name:`Details for ${platform}`}).click();
  const panel=page.getByRole("dialog");await expect(panel.locator("article")).toHaveCount(2);
  for(const label of labels) await expect(panel.getByText(label,{exact:true})).toBeVisible();
  await page.keyboard.press("Escape");
 }
});
test("cloud and SaaS identities sit between platforms and agents with their source role",async({page},testInfo)=>{
 await setup(page);await page.setViewportSize({width:1440,height:1000});
 const data=agentEstateFixture();
 const cloud=data.items.find(event=>event.observation_id==="cloud-event")!;
 const saas=data.items.find(event=>event.observation_id==="saas-event")!;
 data.items=[
  {...cloud,actor:{identity:{source_subject:"code-review-role",subject_key:"iam-role",authority:"cloud_iam"}},agent:{...cloud.agent,name:"code-review-prod"}},
  {...saas,saas:{tenant_key:"tenant"},actor:{identity:{email:"owner@example.test",subject_key:"owner"}},inventory:{user_role:"creator"},agent:{...saas.agent,name:"code-review-prod",platform:"Google AI"}},
 ];data.total=2;data.findings=[];data.identities={};
 await page.route("**/api/v1/tally/event-stream?**",route=>{
  const params=new URL(route.request().url()).searchParams;
  return route.fulfill({json:params.has("include_identity")?data:eventStreamFixture(params)});
 });
 await page.goto("/");await map(page).getByRole("button",{name:"Expand all branches"}).click();
 await map(page).getByRole("button",{name:"Fit map"}).click();
 for(const label of ["AWS → code-review-role","code-review-role → code-review-prod","Google AI → owner@example.test","owner@example.test → code-review-prod"]) await expect(map(page).locator(`[data-agent-link="${label}"]`)).toHaveCount(1);
 await expect(map(page).locator('[data-agent-kind="identity"]')).toHaveCount(2);
 await expect(map(page).getByText("IDENTITY",{exact:true})).toBeVisible();
 await expect(node(page,"owner@example.test")).toHaveAccessibleName(/Creator · configuration/);
 await expect(node(page,"code-review-role")).toHaveAccessibleName(/Cloud principal · configuration/);
 await map(page).screenshot({path:testInfo.outputPath("cloud-saas-identities.png")});
 await node(page,"code-review-role").click();await map(page).getByRole("button",{name:"Details for code-review-role"}).click();
 const panel=page.getByRole("dialog");await expect(panel).toContainText("Cloud principal");await expect(panel).toContainText("Cloud IAM");await expect(panel).toContainText("Configuration or discovery evidence");
});
test("authorization filters are shared with findings and refresh preserves status",async({page})=>{
 await setup(page);await page.goto("/");
 await page.getByRole("group",{name:"Map authorization"}).getByRole("button",{name:"Unsanctioned",exact:true}).click();
 await expect(findings(page).getByRole("button",{name:"Unsanctioned",exact:true})).toHaveAttribute("aria-pressed","true");
 await expect(page.getByText(/1 of 1 retained events loaded/)).toBeVisible();
 await page.getByRole("button",{name:"Refresh overview"}).click();
 await expect(findings(page).getByRole("button",{name:"Unsanctioned",exact:true})).toHaveAttribute("aria-pressed","true");
 await findings(page).getByRole("button",{name:"Sanctioned",exact:true}).click();
 await expect(page.getByRole("group",{name:"Map authorization"}).getByRole("button",{name:"Sanctioned",exact:true})).toHaveAttribute("aria-pressed","true");
});
test("map pagination pins the snapshot, deduplicates events, and refresh retains loaded extent",async({page})=>{
 await setup(page);const requests:URL[]=[];
 await page.route("**/api/v1/tally/event-stream?**",route=>{const url=new URL(route.request().url());if(url.searchParams.has("include_identity")) requests.push(url);return route.fulfill({json:eventStreamFixture(url.searchParams)});});
 await page.goto("/");await expect(page.getByText(/200 of 265 retained events loaded/)).toBeVisible();
 await page.getByRole("button",{name:"Load more evidence"}).click();await expect(page.getByText(/265 of 265 retained events loaded/)).toBeVisible();
 expect(requests.find(request=>request.searchParams.get("page")==="2")?.searchParams.get("snapshot")).toBe("1792145000000");
 const beforeRefresh=requests.length;
 await page.getByRole("button",{name:"Refresh overview"}).click();await expect(page.getByText(/265 of 265 retained events loaded/)).toBeVisible();
 expect(requests.slice(beforeRefresh).map(r=>r.searchParams.get("page"))).toEqual(["1","2"]);
 expect(requests[beforeRefresh].searchParams.has("snapshot")).toBe(false);
});
test("failures offer retry and empty evidence does not synthesize an estate",async({page})=>{
 await setup(page);let fail=true;
 await page.route("**/api/v1/tally/event-stream?**",route=>{const params=new URL(route.request().url()).searchParams;if(!params.has("include_identity")) return route.fulfill({json:eventStreamFixture(params)});return fail ? route.fulfill({status:503,json:{error:"unavailable"}}) : route.fulfill({json:{...agentEstateFixture(),items:[],findings:[],total:0}});});
 await page.goto("/");await expect(page.getByRole("region",{name:"Agent overview"}).getByRole("alert")).toContainText("agent map could not load");
 fail=false;await page.getByRole("button",{name:"Retry map"}).click();
 await expect(map(page)).toContainText("No retained agent or AI service evidence yet.");await expect(node(page,"Corp IT")).toHaveCount(0);
});
test("mobile map controls fit within the viewport and details close with Escape",async({page})=>{
 await setup(page);await page.setViewportSize({width:390,height:844});await page.goto("/");
 await expect(map(page)).toBeVisible();expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2)).toBe(true);
 await map(page).getByRole("button",{name:"Zoom in"}).click();await map(page).getByRole("button",{name:"Fit map"}).click();
 await map(page).getByRole("button",{name:"Details for AI estate"}).click();await expect(page.getByRole("dialog")).toBeVisible();
 await page.keyboard.press("Escape");await expect(page.getByRole("dialog")).toHaveCount(0);
});
test("legacy finding links preserve the requested filter",async({page})=>{
 await setup(page);await page.goto("/findings?view=sanctioned");await expect(page).toHaveURL(/\/\?view=sanctioned#findings$/);
 await expect(findings(page).getByRole("button",{name:"Sanctioned",exact:true})).toHaveAttribute("aria-pressed","true");
});

for (const viewport of [{ width: 1440, height: 1000 }, { width: 390, height: 844 }]) {
 test(`canvas fills the workspace and expansion stays anchored at ${viewport.width}px`, async ({ page }) => {
  await setup(page); await page.setViewportSize(viewport);
  const data = agentEstateFixture(), saas = data.items.find(event => event.observation_id === "saas-event")!;
  const apps = Array.from({ length: 18 }, (_, i) => ({ ...saas, observation_id: `saas-${i}`, agent: { ...saas.agent, key: `agent-${i}`, platform: `Business app ${String(i).padStart(2,"0")}` }, saas: { ...saas.saas, application_key: `app-${i}` } }));
  data.items = [...data.items.filter(event => event !== saas), ...apps]; data.total = data.items.length;
  await page.route("**/api/v1/tally/event-stream?**", route => {
   const params = new URL(route.request().url()).searchParams;
   return route.fulfill({ json: params.has("include_identity") ? data : eventStreamFixture(params) });
  });
  await page.goto("/"); await expect(page.getByText(/23 of 23 retained events loaded/)).toBeVisible();
  const branch = node(page,"SaaS"), tile = branch.locator("svg").first(), text = branch.locator('text[id$="-label"]');
  const before = (await tile.boundingBox())!, beforeText = (await text.boundingBox())!;
  const stageBefore = (await map(page).boundingBox())!, workspace = page.getByRole("main");
  const available = await workspace.evaluate(element => ({ height: element.clientHeight, top: element.getBoundingClientRect().top }));
  let anchored = before;
  async function expectAnchored(reference = anchored) {
   await expect(branch).toBeInViewport();
   const after = (await tile.boundingBox())!, afterText = (await text.boundingBox())!;
   for (const key of ["x", "y", "width", "height"] as const) expect(Math.abs(after[key] - reference[key])).toBeLessThan(1);
   expect(Math.abs(afterText.height - beforeText.height)).toBeLessThan(1);
  }
  await branch.click(); await expect(branch).toHaveAttribute("aria-expanded","true");
  await expect.poll(async () => Math.abs((await map(page).boundingBox())!.height - (available.height - 16))).toBeLessThan(1);
  await expect.poll(async () => Math.abs((await map(page).boundingBox())!.y - (available.top + 8))).toBeLessThan(1);
  const stageAfter = (await map(page).boundingBox())!;
  expect(stageAfter.height).toBe(stageBefore.height);
  anchored = { ...before, y: before.y + stageAfter.y - stageBefore.y };
  const scrollAfter = await workspace.evaluate(element => element.scrollTop);
  await expectAnchored();
  // On narrow screens the extra children extend beyond the canvas; no zoom-out occurs.
  await map(page).getByRole("button",{name:"Show 6 more under SaaS"}).press("Enter"); await expectAnchored();
  await branch.press("Enter"); await expect(branch).toHaveAttribute("aria-expanded","false"); await expectAnchored();
  expect(await workspace.evaluate(element => element.scrollTop)).toBe(scrollAfter);
  expect((await map(page).boundingBox())!.height).toBe(stageAfter.height);
  // Panning remains available, and another expansion preserves the new screen position.
  const canvas = map(page).locator('svg[aria-label="Expandable agent relationships"]'), bounds = (await canvas.boundingBox())!;
  const panY = bounds.y + bounds.height * 0.6;
  await page.mouse.move(bounds.x + 35, panY); await page.mouse.down();
  await page.mouse.move(bounds.x + 65, panY + 20, { steps: 5 }); await page.mouse.up();
  const panned = (await tile.boundingBox())!;
  expect(Math.abs(panned.x - anchored.x - 30)).toBeLessThan(1); expect(Math.abs(panned.y - anchored.y - 20)).toBeLessThan(1);
  await branch.press("Enter"); await expectAnchored(panned);
  if (viewport.width > 1000) {
   await map(page).getByRole("button",{name:"Zoom in"}).click();
   const zoomed = (await tile.boundingBox())!;
   expect(zoomed.width).toBeGreaterThan(before.width);
   await branch.press("Enter"); await branch.press("Enter");
   const expanded = (await tile.boundingBox())!;
   for (const key of ["x", "y", "width", "height"] as const) expect(Math.abs(expanded[key] - zoomed[key])).toBeLessThan(1);
   await map(page).getByRole("button",{name:"Fit map"}).click();
   expect((await tile.boundingBox())!.width).toBeLessThan(zoomed.width);
   await map(page).getByRole("button",{name:"Toggle full screen"}).click();
   await expect.poll(async () => (await map(page).boundingBox())!.height).toBe(viewport.height);
   await map(page).getByRole("button",{name:"Toggle full screen"}).click();
   await expect.poll(async () => (await map(page).boundingBox())!.height).toBe(stageAfter.height);
  }
  // Resizing uses the new available height without another automatic scroll or camera reset.
  const transform = await map(page).locator('svg[aria-label="Expandable agent relationships"] > g').getAttribute("transform");
  await page.setViewportSize({ ...viewport, height: viewport.height - 100 });
  await expect.poll(async () => Math.abs((await map(page).boundingBox())!.height - (available.height - 116))).toBeLessThan(1);
  expect(await workspace.evaluate(element => element.scrollTop)).toBe(scrollAfter);
  expect(await map(page).locator('svg[aria-label="Expandable agent relationships"] > g').getAttribute("transform")).toBe(transform);
  // A user may scroll elsewhere; subsequent selection must not pull the canvas back to the top.
  await workspace.evaluate(element => { element.scrollTop -= 24; });
  const manualScroll = await workspace.evaluate(element => element.scrollTop);
  await branch.dispatchEvent("click");
  expect(await workspace.evaluate(element => element.scrollTop)).toBe(manualScroll);
 });
}
