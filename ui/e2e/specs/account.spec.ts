import { expect, test } from "@playwright/test";
import { expectAccessible } from "../a11y";
import {
  createVault,
  itemRow,
  openSettings,
  PASSWORD,
  safetyNumber,
  safetyNumberLines,
} from "../app";

test("safety number: two rows of three groups on a phone", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await createVault(page);
  await openSettings(page, "Account");
  await expect(safetyNumber(page)).toBeVisible();
  expect(await safetyNumberLines(safetyNumber(page))).toBe(2);
});

test("member key and changing the Secret Key", async ({ page }) => {
  await createVault(page);
  await openSettings(page, "Account");
  await expect(page.getByText(/^rsmk1-/)).toBeVisible();
  await expect(safetyNumber(page)).toBeVisible();
  expect(await safetyNumberLines(safetyNumber(page))).toBe(2);
  await page.getByRole("button", { name: "Change Secret Key…" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText(
    "Keep both Emergency Kits. Old files and backups still need the old key.",
  );
  await expect(dialog).toContainText("Change the key on one device only.");
  await expectAccessible(page, "rekey warning");
  await dialog.getByLabel("Master password").fill(PASSWORD);
  await dialog.getByRole("button", { name: "Prepare Emergency Kit" }).click();
  await expect(dialog).toContainText("No key has changed yet.");
  await expect(dialog.getByText("Emergency Kit", { exact: true })).toBeVisible();
  await expectAccessible(page, "new emergency kit");
  const saved = await dialog.locator("dt", { hasText: "Secret Key" }).locator("+ dd").innerText();
  await dialog.getByRole("checkbox", { name: "I saved my Secret Key" }).click();
  await dialog.getByRole("button", { name: "Continue" }).click();
  await dialog.getByLabel("Master password").fill(PASSWORD);
  await dialog.getByLabel("New Secret Key from the saved kit").fill(saved);
  await dialog.getByRole("button", { name: "Confirm key change" }).click();
  await expect(dialog).toContainText("Use the new Emergency Kit for these files");
  await expect(dialog).toContainText("Personal");
  await dialog.getByRole("button", { name: "Done" }).click();
  await expect(dialog).toBeHidden();
});

test("a vault joined as viewer is read-only", async ({ page }) => {
  await createVault(page);
  await openSettings(page, "Vaults");
  await page.getByRole("button", { name: "Choose shared folder…" }).click();
  await page.getByRole("link", { name: "Items" }).click();
  await itemRow(page, "Shared Wi-Fi").click();
  await expect(page.getByText(/Read only: you are a viewer/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Edit" })).toBeDisabled();
  await expectAccessible(page, "viewer item");
  await page.getByRole("button", { name: "More actions" }).click();
  await expect(page.getByRole("menuitem", { name: "Move to trash" })).toBeDisabled();
});
