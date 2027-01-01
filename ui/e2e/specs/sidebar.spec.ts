import { expect, test } from "@playwright/test";
import { createVault, itemRow, openSettings, search, vaultNav } from "../app";

test("one current filter through navigation, search and item details", async ({ page }) => {
  await createVault(page);
  const current = page.getByRole("navigation", { name: "Vault" }).locator('a[aria-current="page"]');
  await expect(current).toHaveCount(1);
  for (const name of ["Logins", "Favorites", "Passkeys", "dev", "Trash", "All items"]) {
    await vaultNav(page, name).click();
    await expect(current).toHaveCount(1);
    await expect(vaultNav(page, name)).toHaveAttribute("aria-current", "page");
  }

  await vaultNav(page, "Logins").click();
  await search(page).fill("GitHub");
  await expect(page).toHaveURL(/q=GitHub/);
  await expect(itemRow(page, "GitHub")).toBeVisible();
  await expect(current).toHaveCount(1);
  await itemRow(page, "GitHub").click();
  await expect(page.getByRole("heading", { level: 1, name: "GitHub" })).toBeVisible();
  await expect(current).toHaveCount(1);
  await expect(vaultNav(page, "Logins")).toHaveAttribute("aria-current", "page");
});

test("vault scope stays current independently of the item filter", async ({ page }) => {
  await createVault(page);
  await openSettings(page, "Vaults");
  await page.getByLabel("New vault name").fill("Work vault");
  await page.getByRole("button", { name: "Create vault" }).click();
  await expect(page.getByRole("button", { name: "Rename Work vault" })).toBeVisible();
  await page.getByRole("link", { name: "Items", exact: true }).click();
  const current = page.getByRole("navigation", { name: "Vault" }).locator('a[aria-current="page"]');
  const personal = page
    .getByRole("navigation", { name: "Vault" })
    .getByRole("link", { name: /^Personal/ });
  await expect(current).toHaveCount(2);
  await personal.click();
  await vaultNav(page, "Logins").click();
  await expect(current).toHaveCount(2);
  await expect(personal).toHaveAttribute("aria-current", "page");
  await expect(vaultNav(page, "Logins")).toHaveAttribute("aria-current", "page");
  await expect(vaultNav(page, "All items")).not.toHaveAttribute("aria-current", "page");
  await expect(vaultNav(page, "All vaults")).not.toHaveAttribute("aria-current", "page");

  await itemRow(page, "GitHub").click();
  await expect(page.getByRole("heading", { level: 1, name: "GitHub" })).toBeVisible();
  await expect(current).toHaveCount(2);
  await expect(personal).toHaveAttribute("aria-current", "page");
  await vaultNav(page, "All vaults").click();
  await expect(current).toHaveCount(2);
  await expect(vaultNav(page, "All vaults")).toHaveAttribute("aria-current", "page");
  await expect(vaultNav(page, "All items")).toHaveAttribute("aria-current", "page");
});
