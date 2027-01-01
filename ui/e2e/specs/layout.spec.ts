import { expect, type Page, test } from "@playwright/test";
import { choose, createVault, itemRow, openSettings, vaultNav } from "../app";

const filters = (page: Page) => page.getByRole("button", { name: /^Filters:/ });

// Rail layout from 768 px; the items sidebar only from 1024 px, a filters drawer below.
test("two panes at 800×600 and 1000×700: detail fits, filters in a drawer", async ({ page }) => {
  for (const { width, height } of [
    { width: 800, height: 600 },
    { width: 1000, height: 700 },
  ]) {
    await page.setViewportSize({ width, height });
    if (width === 800) await createVault(page);
    await expect(filters(page)).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Vault" })).toBeHidden();
    await itemRow(page, "GitHub").click();
    await expect(page.getByRole("heading", { level: 1, name: "GitHub" })).toBeVisible();
    const edit = await page.getByRole("button", { name: "Edit" }).boundingBox();
    expect(edit).not.toBeNull();
    expect((edit?.x ?? 0) + (edit?.width ?? 0)).toBeLessThanOrEqual(width);
    const searchBox = await page.getByRole("searchbox", { name: "Search items" }).boundingBox();
    expect(searchBox?.width).toBeGreaterThanOrEqual(200);
  }
});

/** Every sidebar entry's label takes one line (20 px at text-sm). */
async function expectOneLineLabels(page: Page, nav: string): Promise<void> {
  const heights = await page
    .getByRole("navigation", { name: nav })
    .getByRole("link")
    .evaluateAll((links) =>
      links.map((link) => [link.textContent, link.querySelector("span")?.offsetHeight ?? 0]),
    );
  for (const [label, height] of heights) expect(height, `${label}`).toBeLessThanOrEqual(20);
}

test("three panes at 1280×800: sidebar, no filters drawer", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await createVault(page);
  await expect(page.getByRole("navigation", { name: "Vault" })).toBeVisible();
  await expect(filters(page)).toBeHidden();
  await expectOneLineLabels(page, "Vault");

  // A vault without cards lists no Cards entry.
  await openSettings(page, "Vaults");
  await page.getByLabel("New vault name").fill("Family");
  await page.getByRole("button", { name: "Create vault" }).click();
  await page.getByRole("link", { name: "Items" }).click();
  await expect(vaultNav(page, "Cards")).toBeVisible();
  await vaultNav(page, "Family").click();
  await expect(vaultNav(page, "Favorites")).toBeVisible();
  await expect(vaultNav(page, "Cards")).toHaveCount(0);

  await openSettings(page, "Appearance");
  await choose(page, "Language", "Русский");
  await page.getByRole("link", { name: "Записи" }).click();
  const nav = page.getByRole("navigation", { name: "Хранилище" });
  await nav.getByRole("link", { name: /^Все хранилища/ }).click();
  await expect(nav.getByRole("link", { name: /^Одноразовые коды/ })).toBeVisible();
  await expectOneLineLabels(page, "Хранилище");
});
