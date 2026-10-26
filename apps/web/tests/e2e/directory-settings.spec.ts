import { expect, test } from "@playwright/test";

test("SCIM setup recovers from outages, issues a one-time token and supports rotation and disconnect", async ({page,baseURL}, testInfo) => {
 await page.context().addCookies([{name:"tally_session",value:"directory-test",url:baseURL!}]);
 await page.route("**/api/v1/auth/**",route=>route.fulfill({json:route.request().url().endsWith("/email") ? {configured:false,source:null,enabled:false,provider:"smtp",from_email:"",from_name:null,settings:{},secrets_set:[],public_url_configured:true} : {user:{id:"admin",role:"admin",email:"admin@example.test"}}}));
 await page.route("**/api/v1/tally/**",route=>route.fulfill({json:route.request().url().endsWith("/data/sample")?{active:false}: {}}));
 let connected=false,enabled=true,generation=0,firstLoad=true;
 await page.route("**/api/v1/tally/directory/connections**",route=>{
  const method=route.request().method();
  if(method==="GET" && firstLoad){firstLoad=false;return route.fulfill({status:503,json:{error:"Directory settings temporarily unavailable"}});}
  if(method==="POST"){connected=true;generation++;return route.fulfill({json:{id:"directory",base_url:"/api/v1/tally/scim/v2",token:`tally_scim_fixture_${generation}`}});}
  if(method==="DELETE"){enabled=false;return route.fulfill({status:204});}
  return route.fulfill({json:{base_url:"/api/v1/tally/scim/v2",items:connected?[{id:"directory",name:"Entra employees",enabled,token_prefix:enabled?"tally_scim_fixture":null,last_seen_at:null,users:12,groups:3,departments:2}]:[]}});
 });
 await page.goto("/settings");
 const card=page.getByLabel("SCIM directory settings");
 await expect(card.getByRole("alert")).toContainText("temporarily unavailable");
 await card.getByRole("button",{name:"Retry directory settings"}).click();
 await expect(card.getByLabel("SCIM tenant URL")).toHaveValue(`${baseURL}/api/v1/tally/scim/v2`);
 await card.getByLabel("Directory name").fill("Entra employees");await card.getByRole("button",{name:"Add directory",exact:true}).click();
 await expect(card.getByLabel("SCIM provisioning token")).toHaveValue("tally_scim_fixture_1");
 await expect(card.getByLabel("SCIM provisioning token")).toHaveAttribute("type","password");
 await expect(card).toContainText("12 users · 3 groups · 2 departments");
 await card.screenshot({path:testInfo.outputPath("scim-settings-desktop.png")});
 await card.getByRole("button",{name:"Done",exact:true}).click();await expect(card.getByLabel("SCIM provisioning token")).toHaveCount(0);
 await card.getByRole("button",{name:"Rotate token",exact:true}).click();await expect(card.getByLabel("SCIM provisioning token")).toHaveValue("tally_scim_fixture_2");
 await card.getByRole("button",{name:"Disconnect",exact:true}).click();await expect(card.getByLabel("SCIM provisioning token")).toHaveCount(0);await expect(card.getByRole("button",{name:"Reconnect",exact:true})).toBeVisible();
 await page.setViewportSize({width:390,height:844});expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2)).toBe(true);
 await card.screenshot({path:testInfo.outputPath("scim-settings-mobile.png")});
});
