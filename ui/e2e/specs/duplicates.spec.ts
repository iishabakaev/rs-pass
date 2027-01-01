import { expect, type Page, test } from "@playwright/test";
import { expectAccessible } from "../a11y";
import { createVault, search } from "../app";

const open = (page: Page, link: string) => page.getByRole("link", { name: link }).click();
const section = (page: Page) => page.getByRole("region", { name: "Duplicate items" });
const rows = (page: Page) =>
  page.getByRole("list", { name: "All items" }).getByRole("link", { name: /^Imported bank/ });

/** Imports the mock file `times` times with "Skip duplicates" off: identical logins. */
async function importCopies(page: Page, times: number): Promise<void> {
  await open(page, "Import & export");
  for (let i = 0; i < times; i++) {
    await page.getByRole("button", { name: "Choose file…" }).click();
    await page.getByRole("button", { name: "Preview" }).click();
    const skip = page.getByRole("checkbox", { name: "Skip duplicates" });
    if (i > 0) {
      await expect(skip).toBeChecked();
      await skip.click();
      await expect(skip).not.toBeChecked();
    }
    await page.getByRole("button", { name: "Import", exact: true }).click();
    await expect(page.getByText("Imported 1 item")).toBeVisible();
  }
}

test("password health lists identical items; clean up all after a confirmation", async ({
  page,
}) => {
  await createVault(page);
  await importCopies(page, 3);
  await open(page, "Password health");
  await expect(section(page)).toContainText("Imported bank");
  await expect(section(page)).toContainText("3 copies");
  await expectAccessible(page, "duplicate items");

  await section(page).getByRole("button", { name: "Clean up all…" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Move 2 duplicates to trash?" });
  await expect(dialog).toContainText("You can restore the others from Trash for 30 days.");
  await dialog.getByRole("button", { name: "Move to trash" }).click();
  await expect(page.getByText("2 duplicates moved to trash")).toBeVisible();
  await expect(section(page)).toBeHidden();

  await open(page, "Items");
  await search(page).fill("Imported bank");
  await expect(rows(page)).toHaveCount(1);
});

test("phone: keep the newest of one group, then Undo", async ({ page }) => {
  await createVault(page);
  await importCopies(page, 2);
  await page.setViewportSize({ width: 390, height: 844 });
  await page
    .getByRole("navigation", { name: "Main" })
    .getByRole("link", { name: "Health" })
    .click();
  const keep = section(page).getByRole("button", {
    name: "Keep newest, trash the rest: Imported bank",
  });
  await keep.scrollIntoViewIfNeeded();
  const box = await keep.boundingBox();
  expect(box?.height).toBeGreaterThanOrEqual(44);
  expect((box?.x ?? 0) + (box?.width ?? 0)).toBeLessThanOrEqual(390);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await expectAccessible(page, "phone duplicate items");

  await keep.click();
  await expect(page.getByText("1 duplicate moved to trash")).toBeVisible();
  await expect(section(page)).toBeHidden();
  await page.getByRole("button", { name: "Undo" }).click();
  await expect(section(page)).toContainText("2 copies");
});
