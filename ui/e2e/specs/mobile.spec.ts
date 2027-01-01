import { expect, type Locator, type Page, test } from "@playwright/test";
import { expectAccessible } from "../a11y";
import { choose, createVault, itemRow, openSettings, settingsSection } from "../app";

/** Same key as `ui/src/lib/mock/autofill.ts` `MOCK_PLATFORM_KEY`. */
const MOCK_PLATFORM_KEY = "rs-pass:mock-platform";
const TITLE = "Phone Login";

const tabs = (page: Page) => page.getByRole("navigation", { name: "Main" });
const sections = (page: Page) => page.getByRole("navigation", { name: "Settings sections" });
const heading = (page: Page, name: string) =>
  expect(page.getByRole("heading", { level: 1, name })).toBeVisible();

async function expectTouchTarget(target: Locator): Promise<void> {
  const box = await target.boundingBox();
  expect(box?.width).toBeGreaterThanOrEqual(44);
  expect(box?.height).toBeGreaterThanOrEqual(44);
}

/** Height of the active-tab indicator (`::before`); `auto` when there is none. */
const indicatorHeight = (tab: Locator) =>
  tab.evaluate((el) => getComputedStyle(el, "::before").height);

async function asPlatform(page: Page, platform: "android" | "ios"): Promise<void> {
  await page.addInitScript(
    ([key, value]) => localStorage.setItem(key, value),
    [MOCK_PLATFORM_KEY, platform],
  );
}

test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });

test("phone layout: tabs, list and detail screens, filters drawer", async ({ page }) => {
  await createVault(page);

  await test.step("tab bar and top bar", async () => {
    for (const name of ["Items", "Generator", "Health", "Settings"]) {
      await expectTouchTarget(tabs(page).getByRole("link", { name }));
    }
    for (const name of ["Generator", "Health", "Settings", "Items"]) {
      const tab = tabs(page).getByRole("link", { name });
      await tab.click();
      await expect(page.getByRole("banner").getByRole("heading", { level: 1 })).toHaveText(name);
      await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
      expect(await indicatorHeight(tab)).toBe("2px");
      const other = tabs(page).getByRole("link", { name: name === "Items" ? "Settings" : "Items" });
      expect(await indicatorHeight(other)).not.toBe("2px");
    }
    await expect(tabs(page).getByRole("link", { name: "Import & export" })).toHaveCount(0);
    await expectTouchTarget(page.getByRole("banner").getByRole("button", { name: "Lock" }));
  });

  await test.step("add a login, then back to the list", async () => {
    await expectTouchTarget(page.getByRole("button", { name: "New item" }));
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByRole("menuitem", { name: "Login" }).click();
    await page.getByLabel("Title").fill(TITLE);
    await page.getByLabel("Username", { exact: true }).fill("phone-user");
    const banner = page.getByRole("banner");
    await expect(banner.getByRole("heading", { level: 1 })).toHaveText("New item");
    await expect(banner.getByRole("button", { name: "Cancel" })).toBeVisible();
    await banner.getByRole("button", { name: "Save" }).click();
    await heading(page, TITLE);
    await expect(itemRow(page, TITLE)).toBeHidden();
    await page.getByRole("link", { name: "Back" }).click();
    await heading(page, "Items");
    await expect(itemRow(page, TITLE)).toBeVisible();
  });

  await test.step("item detail and back", async () => {
    await itemRow(page, "GitHub").click();
    await heading(page, "GitHub");
    const banner = page.getByRole("banner");
    await expect(banner.getByRole("link", { name: "Back" })).toBeVisible();
    await expect(banner.getByRole("heading", { level: 1, name: "GitHub" })).toBeVisible();
    await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
    // The item's actions are the bar's trailing items (no Sync now or Lock here).
    for (const name of ["Remove from favorites", "More actions", "Edit"])
      await expectTouchTarget(banner.getByRole("button", { name }));
    await expect(banner.getByRole("button", { name: "Lock" })).toHaveCount(0);
    await banner.getByRole("button", { name: "More actions" }).click();
    await expect(page.getByRole("menuitem", { name: "History" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("searchbox", { name: "Search items" })).toBeHidden();
    await expectTouchTarget(page.getByRole("button", { name: "Copy Username" }));
    const deletePasskey = page.getByRole("button", { name: "Delete passkey for github.com" });
    await expectTouchTarget(deletePasskey);
    await deletePasskey.scrollIntoViewIfNeeded();
    await expect(deletePasskey).toBeInViewport();
    const wide = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth);
    expect(wide, "nothing scrolls sideways").toBe(false);
    await page.getByRole("link", { name: "Back" }).click();
    await expect(itemRow(page, "GitHub")).toBeVisible();
  });

  await test.step("filters drawer", async () => {
    await page.getByRole("button", { name: /^Filters:/ }).click();
    const drawer = page.getByRole("dialog", { name: "Filters" });
    await expect(drawer).toBeVisible();
    await drawer.getByRole("link", { name: "Favorites" }).click();
    await expect(drawer).toBeHidden();
    await expect(page.getByRole("button", { name: "Filters: Favorites" })).toBeVisible();
    await expect(itemRow(page, TITLE)).toBeHidden();
  });

  await test.step("lock from the top bar", async () => {
    await page.getByRole("banner").getByRole("button", { name: "Lock" }).click();
    await expect(page.getByText("Unlock vault")).toBeVisible();
  });
});

test.describe("Russian phone at 360×780", () => {
  test.use({ viewport: { width: 360, height: 780 } });

  /** The mock backend lives in the page: create in English, then switch in Settings. */
  async function createRussianVault(page: Page): Promise<void> {
    await createVault(page);
    await openSettings(page, "Appearance");
    await choose(page, "Language", "Русский");
    await page
      .getByRole("navigation", { name: "Главное меню" })
      .getByRole("link", { name: "Записи" })
      .click();
  }

  test("phone layout: search row, filters row, New item floats on Android", async ({ page }) => {
    await asPlatform(page, "android");
    await createRussianVault(page);
    const searchBox = page.getByRole("searchbox", { name: "Поиск записей" });
    await expect(searchBox).toHaveAttribute("placeholder", "Поиск");
    expect((await searchBox.boundingBox())?.width).toBeGreaterThanOrEqual(200);
    const fab = page.getByRole("button", { name: "Новая запись" });
    await expectTouchTarget(fab);
    await expect(fab).toHaveCSS("position", "fixed");
    await fab.click();
    await expect(page.getByRole("menuitem", { name: "Логин" })).toBeVisible();
  });

  test("phone layout: New item stays in the toolbar on iOS", async ({ page }) => {
    await asPlatform(page, "ios");
    await createRussianVault(page);
    const newItem = page.getByRole("button", { name: "Новая запись" });
    await expectTouchTarget(newItem);
    await expect(newItem).not.toHaveCSS("position", "fixed");
  });
});

test("settings on desktop narrow window: section list, Back, no Autofill section", async ({
  page,
}) => {
  await createVault(page);
  await tabs(page).getByRole("link", { name: "Settings" }).click();
  await heading(page, "Settings");
  await expect(sections(page).getByRole("link")).toHaveText([
    "Security",
    "Appearance",
    "Account",
    "Vaults",
    "Sync",
    "Browser extension",
    "SSH agent",
    "AI agents",
    "Dev secret files",
    "About",
  ]);
  await expectTouchTarget(sections(page).getByRole("link", { name: "Sync" }));
  await settingsSection(page, "Sync");
  await heading(page, "Sync");
  await expect(page.getByRole("heading", { name: "Sync", level: 2 })).toBeVisible();
  await expect(sections(page)).toHaveCount(0);
  await page.getByRole("banner").getByRole("link", { name: "Back" }).click();
  await heading(page, "Settings");
  await settingsSection(page, "SSH agent");
  await expect(page.getByRole("heading", { name: "SSH agent", level: 2 })).toBeVisible();
  // The tab returns to the list.
  await tabs(page).getByRole("link", { name: "Settings" }).click();
  await expect(sections(page)).toBeVisible();
  await page.getByRole("banner").getByRole("link", { name: "Import & export" }).click();
  await heading(page, "Import & export");
});

test("settings on Android: biometric unlock, Autofill, suggest while locked, no desktop-only sections", async ({
  page,
}) => {
  await asPlatform(page, "android");
  // Named as a feature on the offer, lowercase in running text.
  await createVault(page, { biometric: "Turn on biometric unlock" });
  await expect(page.getByRole("banner").getByRole("link", { name: "Import & export" })).toHaveCount(
    0,
  );
  await tabs(page).getByRole("link", { name: "Settings" }).click();
  await expect(sections(page).getByRole("link")).toHaveText([
    "Security",
    "Appearance",
    "Autofill",
    "Account",
    "Vaults",
    "Sync",
    "About",
  ]);
  await settingsSection(page, "Appearance");
  await expect(page.getByText("Website icons")).toHaveCount(0);
  await openSettings(page, "Security");
  await expect(page.getByRole("switch", { name: "Unlock with biometrics" })).toBeChecked();
  const background = page.getByRole("combobox", { name: "Lock in the background after" });
  await expect(background).toContainText("2 min");
  await choose(page, "Lock in the background after", "Immediately");

  await openSettings(page, "Autofill");
  await expect(page.getByText(/^Off: choose rs-pass/)).toBeVisible();
  await page.getByRole("button", { name: "Open system settings" }).click();
  await expect(page.getByText(/^On: rs-pass fills/)).toBeVisible();

  const suggest = page.getByRole("switch", { name: "Suggest while locked" });
  await expect(suggest).toBeChecked();
  await suggest.click();
  await expect(suggest).not.toBeChecked();
  await suggest.click();
  await expect(suggest).toBeChecked();

  // Per vault, on this device: a second vault can stay out of locked suggestions.
  await openSettings(page, "Vaults");
  await page.getByLabel("New vault name").fill("Work");
  await page.getByRole("button", { name: "Create vault" }).click();
  await openSettings(page, "Autofill");
  const work = page.getByRole("switch", { name: "Suggest Work while locked" });
  await expect(work).toBeChecked();
  await work.click();
  await expect(work).not.toBeChecked();
  await expect(page.getByRole("switch", { name: "Suggest Personal while locked" })).toBeChecked();

  // Several vaults at phone width: the sync list stacks, nothing scrolls sideways.
  await openSettings(page, "Sync");
  await expect(page.getByRole("tablist").getByRole("tab")).toHaveText([
    "Folder",
    "Server",
    "Direct",
  ]);
  await expect(page.getByRole("button", { name: "Choose sync folder…" })).toBeVisible();
  await page.getByRole("button", { name: "Set up sync for Work" }).click();
  await page.getByRole("tab", { name: "Server" }).click();
  await page.locator("#sync-server").fill("https://sync.test");
  await page.getByRole("button", { name: "Connect to server" }).click();
  await expect(page.getByRole("button", { name: "Sync details of Work" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Set up sync for Personal" })).toBeVisible();
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  expect(overflow).toBeLessThanOrEqual(0);
});

/** Steps to do are one tappable row each; titles fit on one line without being cut. */
async function expectChecklistRows(page: Page, region: RegExp, count: number): Promise<void> {
  const rows = page.getByRole("region", { name: region }).getByRole("listitem").getByRole("button");
  await expect(rows).toHaveCount(count);
  for (const row of await rows.all()) {
    expect((await row.boundingBox())?.height).toBeGreaterThanOrEqual(44);
    const title = row.locator("span").first();
    const fits = await title.evaluate(
      (el) => el.scrollWidth <= el.clientWidth && el.getClientRects().length === 1,
    );
    expect(fits, await title.innerText()).toBe(true);
  }
}

test("setup checklist: rows at 390 px in English and Russian", async ({ page }) => {
  await asPlatform(page, "android");
  await createVault(page);
  await expectChecklistRows(page, /^Get started/, 2);
  await expect(
    page.getByRole("region", { name: /^Get started/ }).getByRole("listitem"),
  ).toHaveCount(3);
  await openSettings(page, "Appearance");
  await choose(page, "Language", "Русский");
  await page
    .getByRole("navigation", { name: "Главное меню" })
    .getByRole("link", { name: "Записи" })
    .click();
  await expectChecklistRows(page, /^Начало работы/, 2);
});

/** `--brand` as the browser resolves it, to compare with computed colours. */
const brandColour = (page: Page) =>
  page.evaluate(() => {
    const probe = document.body.appendChild(document.createElement("div"));
    probe.style.color = "var(--brand)";
    const colour = getComputedStyle(probe).color;
    probe.remove();
    return colour;
  });

test("iOS: iCloud instead of a folder picker, direct sync without local discovery, Face ID label", async ({
  page,
}) => {
  await asPlatform(page, "ios");
  await page.goto("/");
  await page.getByRole("button", { name: /Join existing vault/ }).click();
  await expect(page.getByRole("tab")).toHaveText(["iCloud", "Server", "Direct"]);
  await page.getByRole("tab", { name: "iCloud" }).click();
  await expect(page.getByRole("button", { name: "Use iCloud Drive" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Choose sync folder…" })).toHaveCount(0);
  await createVault(page);
  await openSettings(page, "Security");
  await expect(page.getByText("Unlock with Face ID")).toBeVisible();
  await openSettings(page, "Sync");
  await expect(page.getByRole("tab")).toHaveText(["iCloud", "Server", "Direct"]);
  await page.getByRole("tab", { name: "Direct" }).click();
  await expect(page.getByRole("button", { name: "Use direct sync" })).toBeVisible();
  await expect(page.getByText("Find devices on the local network")).toHaveCount(0);
  await page.getByRole("tab", { name: "iCloud" }).click();
  await page.getByRole("button", { name: "Use iCloud Drive" }).click();
  await expect(page.getByText(/iCloud~dev~rs-pass/)).toBeVisible();
});

test("iOS: app mark leads the tab screens' bar, brand tab indicator; import from the top bar, no export", async ({
  page,
}) => {
  await asPlatform(page, "ios");
  await createVault(page);
  const mark = page.getByRole("banner").locator("[data-slot=brand-mark]");
  await expect(mark).toBeVisible();
  const items = tabs(page).getByRole("link", { name: "Items" });
  const brand = await brandColour(page);
  expect(await items.evaluate((el) => getComputedStyle(el, "::before").backgroundColor)).toBe(
    brand,
  );
  await expect(items.locator("svg")).toHaveCSS("color", brand);
  await itemRow(page, "GitHub").click();
  const back = page.getByRole("banner").getByRole("link", { name: "Back" });
  await expect(back).toBeVisible();
  await expect(mark).toHaveCount(0);
  await back.click();

  await page.getByRole("banner").getByRole("link", { name: "Import" }).click();
  await heading(page, "Import");
  await page.getByRole("button", { name: "Choose file…" }).click();
  await page.getByRole("button", { name: "Preview" }).click();
  await expect(page.getByRole("region", { name: "Import preview" })).toBeVisible();
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  expect(overflow).toBeLessThanOrEqual(0);
  await page.getByRole("button", { name: "Import", exact: true }).click();
  await expect(page.getByText("Imported 1 item")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Export" })).toHaveCount(0);
});

test("Android: import from the system picker with preview, no export", async ({ page }) => {
  await asPlatform(page, "android");
  await createVault(page);
  await page.getByRole("banner").getByRole("link", { name: "Import" }).click();
  await heading(page, "Import");
  await page.getByRole("button", { name: "Choose file…" }).click();
  await page.getByRole("button", { name: "Preview" }).click();
  await expect(page.getByRole("region", { name: "Import preview" })).toBeVisible();
  await page.getByRole("button", { name: "Import", exact: true }).click();
  await expect(page.getByText("Imported 1 item")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Export" })).toHaveCount(0);
  await tabs(page).getByRole("link", { name: "Items" }).click();
  await expect(itemRow(page, "Imported bank")).toBeVisible();
});

test("phone screens are accessible", async ({ page }) => {
  await asPlatform(page, "android");
  await createVault(page);
  await expectAccessible(page, "phone items");
  expect(await indicatorHeight(tabs(page).getByRole("link", { name: "Items" }))).toBe("2px");
  await page.getByRole("button", { name: /^Filters:/ }).click();
  await expect(page.getByRole("dialog", { name: "Filters" })).toBeVisible();
  await expectAccessible(page, "phone filters drawer");
  await page.getByRole("button", { name: "Close filters" }).click();
  await itemRow(page, "GitHub").click();
  await heading(page, "GitHub");
  await expectAccessible(page, "phone item detail");
  await page.getByRole("button", { name: "Edit" }).click();
  await expect(page.getByRole("banner").getByRole("button", { name: "Save" })).toBeVisible();
  await expectAccessible(page, "phone item edit");
  await page.getByRole("banner").getByRole("button", { name: "Cancel" }).click();
  await tabs(page).getByRole("link", { name: "Generator" }).click();
  // Copy turns on once a password is generated.
  await expect(page.getByRole("button", { name: "Copy", exact: true })).toBeEnabled();
  await expectAccessible(page, "phone generator");
  await tabs(page).getByRole("link", { name: "Health" }).click();
  await expectAccessible(page, "phone health");
  await tabs(page).getByRole("link", { name: "Settings" }).click();
  await expect(sections(page).getByRole("link", { name: "Autofill" })).toBeVisible();
  await expectAccessible(page, "phone settings");
  await settingsSection(page, "Sync");
  await expect(page.getByRole("heading", { name: "Sync", level: 2 })).toBeVisible();
  await expectAccessible(page, "phone settings sync");
});
