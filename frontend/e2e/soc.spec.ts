import { expect, Page, test } from "@playwright/test";

const ORG = process.env.E2E_ORG ?? "demo";
const PASSWORD = "Demo!Passw0rd#2026";
const shots = process.env.E2E_SHOTS;
const navTo = (page: Page, name: string) => page.locator("aside nav").getByRole("link", { name, exact: true }).click();

async function login(page: Page, email: string) {
  await page.goto("/login");
  await page.getByLabel("Organization ID").fill(ORG);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
}

test("analyst triages an alert end to end", async ({ page }) => {
  await login(page, `soc_analyst@${ORG}.example.com`);
  await expect(page.getByText("Security events")).toBeVisible();
  await page.waitForLoadState("networkidle");
  if (shots) await page.screenshot({ path: `${shots}/dashboard.png`, fullPage: true });

  await navTo(page, "Alerts");
  await expect(page.getByRole("heading", { name: "Alerts" })).toBeVisible();
  if (shots) await page.screenshot({ path: `${shots}/alerts.png` });
  await page.getByRole("link", { name: /Successful login after repeated failures/ }).first().click();
  await expect(page.getByText("Why this alert fired")).toBeVisible();
  await expect(page.getByText(/not the probability that an attack occurred/)).toBeVisible();
  if (shots) await page.screenshot({ path: `${shots}/alert-detail.png`, fullPage: true });

  const ack = page.getByRole("button", { name: "Acknowledge" });
  if (await ack.isVisible()) await ack.click();
  await page.getByPlaceholder("Add an analyst comment…").fill("Checked bastion auth.log; svc_backup creds likely guessed");
  await page.getByRole("button", { name: "Comment" }).click();
  await expect(page.getByText(/svc_backup creds likely guessed/).first()).toBeVisible();
});

test("auditor is read-only", async ({ page }) => {
  await login(page, `read_only_auditor@${ORG}.example.com`);
  await navTo(page, "Alerts");
  await page.locator("tbody a").first().click();
  await expect(page.getByText("Why this alert fired")).toBeVisible();
  await expect(page.getByRole("button", { name: "Resolve" })).toHaveCount(0);
  await expect(page.locator("aside nav").getByRole("link", { name: "Models" })).toBeVisible();
});

test("admin views network, intel, models and administration", async ({ page }) => {
  await login(page, `admin@${ORG}.example.com`);
  for (const [nav, heading, shot] of [["Network", "Network analytics", "network"], ["Threat Intel", "Threat intelligence", "intel"],
    ["Investigate", "Investigate", "investigate"], ["Models", "Detection models", "models"], ["Administration", "Administration", "admin"]]) {
    await navTo(page, nav);
    await expect(page.getByRole("heading", { name: heading })).toBeVisible();
    await page.waitForLoadState("networkidle");
    if (shots) await page.screenshot({ path: `${shots}/${shot}.png`, fullPage: true });
  }
  await page.getByRole("button", { name: "Detection rules" }).click();
  await expect(page.getByText("auth.bruteforce.v1")).toBeVisible();
});
