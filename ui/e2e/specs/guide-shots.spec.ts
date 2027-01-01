import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { itemRow, openSettings, PASSWORD, settingsSection } from "../app";

/** Screenshots for docs/product/guide: `mise run docs:guide-shots` (skipped otherwise). */
const OUT = join(import.meta.dirname, "../../../docs/product/guide/img");

test.skip(!process.env.GUIDE_SHOTS, "only for mise run docs:guide-shots");
test.use({ colorScheme: "light", viewport: { width: 1100, height: 700 }, deviceScaleFactor: 1 });

test("user guide screenshots", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Master password").fill(PASSWORD);
  await page.getByLabel("Confirm password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create vault" }).click();
  await expect(page.getByText("Emergency Kit", { exact: true })).toBeVisible();
  await page.screenshot({ path: join(OUT, "emergency-kit.png") });
  await page.getByRole("checkbox", { name: "I saved my Secret Key" }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Not now" }).click();

  await itemRow(page, "GitHub").click();
  await expect(page.getByRole("heading", { level: 1, name: "GitHub" })).toBeVisible();
  await page.screenshot({ path: join(OUT, "items.png") });

  await openSettings(page, "Vaults");
  await page.getByLabel("New vault name").fill("Family");
  await page.getByRole("button", { name: "Create vault" }).click();
  await settingsSection(page, "Sync");
  await page.getByRole("button", { name: "Set up sync for Family" }).click();
  await page.getByRole("tab", { name: "Server" }).click();
  await page.locator("#sync-server").fill("https://sync.example.org");
  await page.getByRole("button", { name: "Connect to server" }).click();
  const card = page
    .locator("[data-slot=section]")
    .filter({ has: page.getByRole("heading", { name: "Sync", exact: true }) });
  const details = page.getByRole("button", { name: "Sync details of Family" });
  await expect(details).toHaveAttribute("aria-expanded", "true");
  await details.click();
  await expect(card.getByText("Server: https://sync.example.org")).toBeVisible();
  await page.setViewportSize({ width: 1100, height: 1400 });
  await card.screenshot({ path: join(OUT, "sync.png") });
  await page.setViewportSize({ width: 1100, height: 700 });

  await settingsSection(page, "Vaults");
  await page.getByRole("button", { name: "Sharing for Family" }).click();
  const dialog = page.getByRole("dialog", { name: "Sharing: Family" });
  await dialog.getByLabel("Member key").fill(`rsmk1-${"a".repeat(40)}`);
  await dialog.getByRole("button", { name: "Check key" }).click();
  await expect(dialog.getByText(/^\d{5}( \d{5}){5}$/)).toBeVisible();
  await page.screenshot({ path: join(OUT, "sharing.png") });
});
