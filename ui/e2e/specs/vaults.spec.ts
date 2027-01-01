import { expect, test } from "@playwright/test";
import { expectAccessible } from "../a11y";
import {
  createVault,
  itemRow,
  openSettings,
  settingsSection,
  trashOpenItem,
  vaultNav,
} from "../app";

test("empty vault: add the first item or import", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("rs-pass:mock-empty", "1"));
  await createVault(page);
  await expect(page.getByText("No items yet.")).toBeVisible();
  await expect(page.getByRole("link", { name: "Import passwords" })).toBeVisible();
  await expectAccessible(page, "empty vault");
  await page.getByRole("button", { name: "Add your first item" }).click();
  await page.getByRole("menuitem", { name: "Secure note" }).click();
  await expect(page.getByLabel("Title", { exact: true })).toBeFocused();

  await page.getByRole("button", { name: "Cancel" }).click();
  await vaultNav(page, "Favorites").click();
  await expect(page.getByText("No favorites yet. Star an item to find it here.")).toBeVisible();
  // Types lists only kinds with items, and the current filter.
  await expect(vaultNav(page, "Logins")).toHaveCount(0);
  await page.getByRole("button", { name: "New item" }).click();
  await page.getByRole("menuitem", { name: "Login" }).click();
  await page.getByLabel("Title", { exact: true }).fill("Mail");
  await page.getByRole("button", { name: "Save" }).click();
  await vaultNav(page, "Logins").click();
  await itemRow(page, "Mail").click();
  await trashOpenItem(page);
  await expect(page.getByText("No logins yet.")).toBeVisible();
  await expect(vaultNav(page, "Logins")).toBeVisible();
  await page.getByRole("button", { name: "New Login" }).click();
  await expect(page.getByRole("heading", { name: /New item|Login/ }).first()).toBeVisible();
});

test("personal vault: the Personal badge only once it is renamed", async ({ page }) => {
  await createVault(page);
  await openSettings(page, "Vaults");
  const row = (name: string) =>
    page
      .getByRole("listitem")
      .filter({ has: page.getByRole("button", { name: `Rename ${name}` }) });
  await expect(row("Personal")).toBeVisible();
  expect((await row("Personal").innerText()).match(/Personal/g)).toHaveLength(1);
  await page.getByRole("button", { name: "Rename Personal" }).click();
  await page.getByLabel("Name of Personal").fill("Mine");
  await page.getByLabel("Name of Personal").press("Enter");
  await expect(row("Mine")).toContainText("Personal");
});

test("several vaults: create, add items, filter, move, sync per vault", async ({ page }) => {
  await createVault(page);
  await openSettings(page, "Vaults");
  await page.getByLabel("New vault name").fill("Work");
  await page.getByRole("button", { name: "Create vault" }).click();
  await expect(page.getByRole("button", { name: "Rename Work" })).toBeVisible();
  await expectAccessible(page, "settings with vaults");
  await settingsSection(page, "Sync");
  await expect(page.getByRole("checkbox", { name: "Select all" })).toBeChecked();
  await settingsSection(page, "Vaults");

  await page.getByRole("button", { name: "Rename Work" }).click();
  await page.getByLabel("Name of Work").fill("Office");
  await page.getByLabel("Name of Work").press("Enter");
  await expect(page.getByRole("button", { name: "Rename Office" })).toBeVisible();

  await page.getByRole("link", { name: "Items" }).click();
  await vaultNav(page, "Office").click();
  await page.getByRole("button", { name: "New item" }).click();
  await page.getByRole("menuitem", { name: "Login" }).click();
  await expect(page.getByRole("combobox", { name: "Vault" })).toContainText("Office");
  await expectAccessible(page, "new item with vault picker");
  await page.getByLabel("Title").fill("Office VPN");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Office VPN" })).toBeVisible();
  await expect(itemRow(page, "Office VPN")).toBeVisible();
  await expect(itemRow(page, "GitHub")).toBeHidden();

  await vaultNav(page, "All vaults").click();
  await expect(itemRow(page, "GitHub")).toBeVisible();
  await expectAccessible(page, "all vaults");

  await itemRow(page, "Office VPN").click();
  await page.getByRole("button", { name: "Move to vault" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await expectAccessible(page, "move dialog");
  await page.getByRole("button", { name: "Move", exact: true }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
  // Case-sensitive: the demo data has a "personal" tag.
  await page
    .getByRole("navigation", { name: "Vault" })
    .getByRole("link", { name: /^Personal/ })
    .click();
  await expect(itemRow(page, "Office VPN")).toBeVisible();

  await openSettings(page, "Sync");
  await page.getByRole("button", { name: "Set up sync for Office" }).click();
  await expect(page.getByRole("checkbox", { name: "Personal" })).not.toBeChecked();
  await page.getByRole("button", { name: "Choose sync folder…" }).click();
  await expect(page.getByRole("button", { name: "Sync details of Office" })).toBeVisible();
  await expect(page.getByText(/^Folder: .*CloudDocs/)).toBeVisible();
  await expectAccessible(page, "sync settings with several vaults");
  await expect(page.getByRole("heading", { name: "Set up sync for Personal" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Choose sync folder…" })).toBeVisible();
});
