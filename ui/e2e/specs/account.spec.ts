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
  await expect(
    dialog.getByText("Your old Secret Key and Emergency Kit stop working."),
  ).toBeVisible();
  await expect(dialog.getByText(/Change it on one device only/)).toBeVisible();
  await expectAccessible(page, "rekey warning");
  await dialog.getByLabel("Master password").fill(PASSWORD);
  await dialog.getByRole("button", { name: "Change Secret Key" }).click();
  await expect(dialog.getByText("Emergency Kit", { exact: true })).toBeVisible();
  await expectAccessible(page, "new emergency kit");
  await dialog.getByRole("checkbox", { name: "I saved my Secret Key" }).click();
  await dialog.getByRole("button", { name: "Continue" }).click();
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
