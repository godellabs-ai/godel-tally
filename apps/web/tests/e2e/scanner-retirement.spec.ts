import { expect, test } from "@playwright/test";

test("Connectors loads without scan APIs and offers only supported infrastructure connectors", async ({ page }) => {
  const scanRequests: string[] = [];
  page.on("request", request => {
    if (new URL(request.url()).pathname.startsWith("/api/v1/tally/scans")) scanRequests.push(request.url());
  });
  await page.route("**/api/v1/auth/**", route => route.fulfill({ json: {
    user: { id: "admin", role: "admin", email: "admin@example.test" },
  } }));
  await page.route("**/api/v1/tally/connectors", route => route.fulfill({ json: { items: [], jobs: [] } }));
  await page.goto("/connectors");
  await expect(page.getByRole("heading", { name: "Connectors", exact: true })).toBeVisible();
  await page.getByRole("tab", { name: /Infrastructure discovery/ }).click();
  for (const name of ["AWS VPC Flow Logs", "Azure VNet Flow Logs", "Google Cloud VPC Flow Logs"]) {
    await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
  }
  await expect(page.getByText("Native Scanner", { exact: true })).toHaveCount(0);
  await expect(page.getByText("1 · Choose scope", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Review exact scope", exact: true })).toHaveCount(0);
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.getByRole("heading", { name: "AWS VPC Flow Logs", exact: true })).toBeVisible();
  expect(scanRequests).toEqual([]);
});
