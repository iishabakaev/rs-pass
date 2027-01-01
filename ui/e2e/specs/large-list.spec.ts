import { expect, type Page, test } from "@playwright/test";
import { expectAccessible } from "../a11y";
import {
  createVault,
  MOCK_EXTRA_ITEMS_KEY,
  mockCalls,
  openSettings,
  search,
  vaultNav,
} from "../app";

const COUNT = 10_000;

const allItems = (page: Page) =>
  page.getByRole("region", { name: "Items" }).getByRole("list", { name: "All items" });

test.beforeEach(async ({ page }) => {
  // Fake timers: runFor() skips the waits that show no further icon request comes.
  await page.clock.install();
  await page.addInitScript(([key, count]) => localStorage.setItem(key, count), [
    MOCK_EXTRA_ITEMS_KEY,
    String(COUNT),
  ] as const);
  await createVault(page);
  await expect(allItems(page).getByRole("link", { name: /^Site 00001/ })).toBeVisible();
});

test("10 000 items: only rows on screen are mounted; keys and ranges reach the others", async ({
  page,
}) => {
  const list = allItems(page);
  const rows = await list.locator("li").count();
  expect(rows).toBeGreaterThan(5);
  expect(rows).toBeLessThan(60);
  const total = Number(await list.locator("li").first().getAttribute("aria-setsize"));
  expect(total).toBeGreaterThan(COUNT);
  expect(await mockCalls(page, "itemList"), "list, sidebar and checklist share one").toBe(1);
  await vaultNav(page, "Trash").click();
  await expect(page.getByText("Trash is empty.")).toBeVisible();
  await vaultNav(page, "All items").click();
  expect(await mockCalls(page, "itemList"), "trash is in the same list").toBe(1);
  const rowAt = (position: number) =>
    list.locator(`li[aria-posinset="${position}"] [data-item-link]`);

  await test.step("End and arrows move focus to rows that were off screen", async () => {
    await list.getByRole("link", { name: /^Site 00001/ }).focus();
    await page.keyboard.press("End");
    await expect(rowAt(total)).toBeFocused();
    await page.keyboard.press("ArrowUp");
    await expect(rowAt(total - 1)).toBeFocused();
    await page.keyboard.press("Home");
    await expect(rowAt(1)).toBeFocused();
    expect(await list.locator("li").count()).toBeLessThan(60);
  });

  await test.step("Shift-click selects a range whose start scrolled away", async () => {
    await list.getByRole("link", { name: /^Site 00002/ }).click({ modifiers: ["ControlOrMeta"] });
    await list.getByRole("link", { name: /^Site 00002/ }).focus();
    for (let i = 0; i < 60; i++) await page.keyboard.press("ArrowDown");
    await expect(list.getByRole("link", { name: /^Site 00002(?!\d)/ })).toHaveCount(0);
    const end = list.locator("[data-item-link]:focus");
    await end.click({ modifiers: ["Shift"] });
    await expect(page.getByText("61 selected")).toBeVisible();
  });

  await test.step("search ranks in the backend, one call once typing pauses", async () => {
    await page.keyboard.press("Escape");
    const lists = await mockCalls(page, "itemList");
    await search(page).pressSequentially("site 0420");
    await expect(list.locator("[data-item-link]").first()).toContainText("Site 00420");
    expect(await mockCalls(page, "itemSearch")).toBe(1);
    expect(await mockCalls(page, "itemList")).toBe(lists);
  });
});

test("10 000 logins: icons off until turned on, then one request for the rows on screen", async ({
  page,
}) => {
  const list = allItems(page);
  await page.clock.runFor(500);
  expect(await mockCalls(page, "itemIcons"), "icons off").toBe(0);
  await expect(list.locator("img")).toHaveCount(0);

  await openSettings(page, "Appearance");
  const toggle = page.getByRole("switch", { name: "Website icons" });
  await expect(toggle).not.toBeChecked();
  await toggle.click();
  await expect(toggle).toBeChecked();
  await expectAccessible(page, "settings with website icons");
  await page.getByRole("link", { name: "Items" }).click();
  await expect(list.locator("img").first()).toHaveAttribute("src", /^data:image\//);
  // Decorative: the row's title names it.
  await expect(list.locator("img").first()).toHaveAttribute("alt", "");
  await page.clock.runFor(500);
  const first = await mockCalls(page, "itemIcons");
  expect(first).toBeLessThanOrEqual(2);
  // Past the first re-ask (1.5 s) and its back-off.
  await page.clock.runFor(10_000);
  expect(await mockCalls(page, "itemIcons"), "all answered: no polling").toBe(first);

  const lists = await mockCalls(page, "itemList");
  await list.locator("li").first().hover();
  await page.mouse.wheel(0, 5000);
  await expect.poll(() => mockCalls(page, "itemIcons")).toBe(first + 1);
  await expect(list.locator("img").last()).toHaveAttribute("src", /^data:image\//);
  await page.clock.runFor(10_000);
  expect(await mockCalls(page, "itemIcons")).toBe(first + 1);
  expect(await mockCalls(page, "itemList")).toBe(lists);
});
