import { expect, type Page, test } from "@playwright/test";
import { expectAccessible } from "../a11y";
import {
  createVault,
  itemRow,
  mockCalls,
  openSettings,
  PASSWORD,
  settingsSection,
  vaultNav,
} from "../app";

const heading = (page: Page, name: string) =>
  expect(page.getByRole("heading", { level: 1, name })).toBeVisible();
const items = (page: Page) => page.getByRole("region", { name: "Items" });

test.use({ permissions: ["clipboard-read", "clipboard-write"] });

test("quick copy, recently used, sort", async ({ page }) => {
  await createVault(page);
  const row = itemRow(page, "GitHub");
  await expect(row).toBeVisible();
  const lists = await mockCalls(page, "itemList");

  await test.step("hover copy and row shortcuts", async () => {
    await row.hover();
    await items(page).getByRole("button", { name: "Copy password of GitHub" }).click();
    await expect(page.getByText("Copied", { exact: true })).toBeVisible();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
      "correct-Horse-battery-9",
    );
    await itemRow(page, "Example Mail").focus();
    await page.keyboard.press("ControlOrMeta+KeyC");
    await expect
      .poll(() => page.evaluate(() => navigator.clipboard.readText()))
      .toBe("me@example.com");
    await itemRow(page, "Travel card").focus();
    await page.keyboard.press("ControlOrMeta+Alt+KeyC");
    await expect(page.getByText("This item has no one-time password.")).toBeVisible();
  });

  await test.step("recently used section and sort", async () => {
    const recent = items(page).getByRole("list", { name: "Recently used" });
    await expect(recent.getByRole("link")).toHaveCount(2);
    await expect(recent.getByRole("link").first()).toContainText("Example Mail");
    expect(await mockCalls(page, "itemList"), "copies patch the list, no refetch").toBe(lists);
    await page.mouse.move(0, 0);
    await expect(page.getByRole("tooltip")).toHaveCount(0);
    await expectAccessible(page, "list with recently used");
    await items(page).getByRole("button", { name: "Sort items" }).click();
    await page.getByRole("menuitemcheckbox", { name: "Show recently used in All items" }).click();
    await expect(recent).toHaveCount(0);
    // A checkbox item leaves the menu open.
    await page.getByRole("menuitemradio", { name: "Recently used", exact: true }).click();
    const all = items(page).getByRole("list", { name: "All items" }).getByRole("link");
    await expect(all.first()).toContainText("Example Mail");
    await expect(all.nth(1)).toContainText("GitHub");
  });
});

test("multi-select: favorite, tag, trash, restore", async ({ page }) => {
  await createVault(page);
  await itemRow(page, "Example Mail").click({ modifiers: ["ControlOrMeta"] });
  await itemRow(page, "Travel card").click({ modifiers: ["Shift"] });
  const bar = page.getByRole("toolbar", { name: "Selected items" });
  await expect(bar.getByText(/selected/)).toHaveText(/\d+ selected/);
  // One row in the 20 rem list column.
  expect(await bar.evaluate((el) => (el as HTMLElement).offsetHeight)).toBeLessThanOrEqual(48);
  await expectAccessible(page, "selection");
  await bar.getByRole("button", { name: "Favorite", exact: true }).click();
  await expect(page.getByText(/items changed/)).toBeVisible();
  await vaultNav(page, "Favorites").click();
  await expect(itemRow(page, "Travel card")).toBeVisible();

  await vaultNav(page, "All items").click();
  // Labelled on screen, not only by tooltip: easy to find.
  await expect(page.getByRole("button", { name: "Select items" })).toHaveText("Select");
  await page.getByRole("button", { name: "Select items" }).click();
  await page.getByRole("checkbox", { name: "Select Example Mail" }).click();
  await page.getByRole("checkbox", { name: "Select Travel card" }).click();
  await bar.getByRole("button", { name: "Tags" }).click();
  await page.getByLabel("Add tag").fill("bulk");
  await page.getByRole("dialog").getByRole("button", { name: "Add" }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await vaultNav(page, "bulk").click();
  await expect(itemRow(page, "Example Mail")).toBeVisible();

  await page.getByRole("button", { name: "Select items" }).click();
  await bar.getByRole("button", { name: "Select all" }).click();
  await bar.getByRole("button", { name: "Move to trash" }).click();
  await vaultNav(page, "Trash").click();
  await page.getByRole("button", { name: "Select items" }).click();
  await bar.getByRole("button", { name: "Select all" }).click();
  await bar.getByRole("button", { name: "Restore" }).click();
  await expect(page.getByText("Trash is empty.")).toBeVisible();
});

test("bulk trash: Undo restores both; delete the selection permanently, then empty trash", async ({
  page,
}) => {
  await createVault(page);
  const rows = items(page).getByRole("list", { name: "All items" }).getByRole("listitem");
  // The mock's demo items; a bare count() could read a list still rendering.
  const total = 9;
  await expect(rows).toHaveCount(total);
  const bar = page.getByRole("toolbar", { name: "Selected items" });
  const trash = async (...titles: string[]) => {
    for (const title of titles) await itemRow(page, title).click({ modifiers: ["ControlOrMeta"] });
    await bar.getByRole("button", { name: "Move to trash" }).click();
    await expect(itemRow(page, titles[0] as string)).toBeHidden();
  };
  await trash("Example Mail", "GitHub");
  await expect(page.getByText("2 items moved to trash")).toBeVisible();
  await page.getByRole("button", { name: "Undo" }).click();
  await expect(itemRow(page, "Example Mail")).toBeVisible();
  await expect(itemRow(page, "GitHub")).toBeVisible();
  await trash("Example Mail", "GitHub");

  await vaultNav(page, "Trash").click();
  await page.getByRole("button", { name: "Select items" }).click();
  await bar.getByRole("button", { name: "Select all" }).click();
  await bar.getByRole("button", { name: "Delete permanently" }).click();
  const confirm = page.getByRole("alertdialog");
  await expect(confirm).toContainText("Delete 2 items permanently?");
  await expectAccessible(page, "delete permanently");
  await confirm.getByRole("button", { name: "Delete" }).click();
  await expect(page.getByText("2 items deleted permanently")).toBeVisible();
  await expect(page.getByText("Trash is empty.")).toBeVisible();
  await vaultNav(page, "All items").click();
  await expect(rows).toHaveCount(total - 2);

  await trash("Travel card");
  await vaultNav(page, "Trash").click();
  await page.getByRole("button", { name: "Empty trash…" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Delete" }).click();
  await expect(page.getByText("1 item deleted permanently")).toBeVisible();
  await expect(page.getByRole("button", { name: "Empty trash…" })).toHaveCount(0);
  await vaultNav(page, "All items").click();
  await expect(rows).toHaveCount(total - 3);
});

test("duplicate, open website, note Markdown", async ({ page }) => {
  await createVault(page);
  await page.context().route("https://github.com/**", (route) => route.fulfill({ body: "ok" }));
  const markdown: string[] = [];
  page.on("request", (r) => {
    if (r.url().includes("NoteMarkdown")) markdown.push(r.url());
  });
  await itemRow(page, "GitHub").click();
  await heading(page, "GitHub");
  expect(markdown, "a login loads no Markdown code").toEqual([]);

  await page.getByRole("button", { name: "More actions" }).click();
  const popup = page.waitForEvent("popup");
  await page.getByRole("menuitem", { name: "Change password on website" }).click();
  expect((await popup).url()).toBe("https://github.com/.well-known/change-password");

  await page.getByRole("button", { name: "More actions" }).click();
  await page.getByRole("menuitem", { name: "Duplicate" }).click();
  const dialog = page.getByRole("dialog", { name: "Duplicate item?" });
  await expect(dialog.getByText(/Earlier versions are not copied/)).toBeVisible();
  await expectAccessible(page, "duplicate dialog");
  await dialog.getByRole("button", { name: "Duplicate" }).click();
  await heading(page, "Copy of GitHub");
  await page.getByRole("button", { name: "Reveal Password" }).click();
  await expect(page.getByText("correct-Horse-battery-9")).toBeVisible();

  await itemRow(page, "Wi-Fi at home").click();
  await expect(page.locator("article strong", { hasText: "home-5g" })).toBeVisible();
  expect(markdown.length, "a note loads it").toBeGreaterThan(0);
});

test("Emergency Kit again, setup checklist, compact list", async ({ page }) => {
  const secretKey = await createVault(page);
  const checklist = page.getByRole("region", { name: /Get started/ });
  await expect(checklist.getByText("Unlock with biometrics")).toBeVisible();
  await expectAccessible(page, "setup checklist");
  await checklist.getByRole("button", { name: "Dismiss setup checklist" }).click();
  await expect(checklist).toHaveCount(0);
  await page.getByRole("link", { name: "Settings" }).click();
  await page.getByRole("link", { name: "Items", exact: true }).click();
  await expect(itemRow(page, "GitHub")).toBeVisible();
  await expect(checklist).toHaveCount(0);

  await openSettings(page, "Account");
  await page.getByRole("button", { name: "Show Emergency Kit…" }).click();
  const ask = page.getByRole("dialog");
  const password = ask.getByLabel("Master password");
  await password.fill("wrong password 1");
  // The master password has the Show/Hide toggle like every password field.
  await ask.getByRole("button", { name: "Show", exact: true }).click();
  await expect(password).toHaveAttribute("type", "text");
  await ask.getByRole("button", { name: "Show Emergency Kit" }).click();
  await expect(ask.getByText("Wrong password or Secret Key.")).toBeVisible();
  await password.fill(PASSWORD);
  await ask.getByRole("button", { name: "Show Emergency Kit" }).click();
  await expect(page.getByText(secretKey)).toBeVisible();
  await expectAccessible(page, "emergency kit again");
  await page.getByRole("checkbox", { name: "I saved my Secret Key" }).click();
  await page.getByRole("button", { name: "Continue" }).click();

  await settingsSection(page, "Appearance");
  await page.getByRole("combobox", { name: "Item list" }).click();
  await page.getByRole("option", { name: "Compact" }).click();
  await page.getByRole("link", { name: "Items", exact: true }).click();
  const box = await itemRow(page, "GitHub").boundingBox();
  expect(box?.height).toBeLessThan(44);
  await page.mouse.move(0, 0);
  // Every title is shown whole; the subtitle gives way. Rows match the virtualizer guess (34 px).
  const rows = await page
    .getByRole("list", { name: "All items" })
    .getByRole("listitem")
    .evaluateAll((items) =>
      items.map((li) => {
        const title = li.querySelector("[data-item-link] span:nth-child(2) > span") as HTMLElement;
        return [title.textContent, title.scrollWidth - title.clientWidth, li.offsetHeight];
      }),
    );
  expect(rows.length).toBeGreaterThan(5);
  for (const [title, cut, height] of rows) {
    expect(cut, `${title} cut`).toBeLessThanOrEqual(0);
    expect(height, `${title} row`).toBe(34);
  }
});

test.describe("phone", () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });

  test("row menu, long press and Select mode", async ({ page }) => {
    await createVault(page);
    const menu = page.getByRole("button", { name: "Actions for GitHub" });
    const box = await menu.boundingBox();
    expect(box?.width).toBeGreaterThanOrEqual(44);
    expect(box?.height).toBeGreaterThanOrEqual(44);
    await menu.click();
    await page.getByRole("menuitem", { name: "Copy password" }).click();
    await expect(page.getByText("Copied", { exact: true })).toBeVisible();

    const row = itemRow(page, "Example Mail");
    const rowBox = await row.boundingBox();
    if (!rowBox) throw new Error("no row");
    const at = { x: rowBox.x + 20, y: rowBox.y + rowBox.height / 2 };
    await row.dispatchEvent("pointerdown", { pointerType: "touch", clientX: at.x, clientY: at.y });
    await expect(page.getByRole("menuitem", { name: "Open website" })).toBeVisible();
    await expectAccessible(page, "row menu");
    await page.keyboard.press("Escape");

    await page.getByRole("button", { name: "Select items" }).click();
    await row.click();
    await expect(page.getByRole("checkbox", { name: "Select Example Mail" })).toBeChecked();
    await expect(page.getByRole("heading", { level: 1, name: "Example Mail" })).toHaveCount(0);
    const bar = page.getByRole("toolbar", { name: "Selected items" });
    await expect(bar.getByRole("button", { name: "Move to trash" })).toBeVisible();
    expect(await bar.evaluate((el) => (el as HTMLElement).offsetHeight)).toBeLessThanOrEqual(48);
  });
});
