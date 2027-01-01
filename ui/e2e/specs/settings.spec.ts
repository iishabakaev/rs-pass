import { expect, test } from "@playwright/test";
import { expectAccessible } from "../a11y";
import {
  choose,
  createVault,
  MOCK_SHORTCUT_SENT_KEY,
  MOCK_SHORTCUT_TAKEN_KEY,
  mockCalls,
  openSettings,
  PASSWORD,
  settingsSection,
} from "../app";

test("Firefox setup uses its own bundled extension alongside Chromium", async ({
  page,
  context,
}) => {
  await createVault(page);
  await openSettings(page, "Browser extension");
  const firefox = page.getByRole("region", {
    name: "Install the extension in Firefox",
    exact: true,
  });
  const chromium = page.getByRole("region", {
    name: /^Install the extension in a Chromium browser/,
  });
  await expect(firefox).toHaveCount(0);
  await page.getByRole("switch", { name: "Firefox", exact: true }).click();
  await expect(firefox).toBeVisible();
  await expect(chromium).toHaveCount(0);
  await expect(firefox).toContainText("about:addons");
  await expect(firefox).toContainText("Install Add-on From File");
  await expect(firefox).toContainText("stays installed after restarting Firefox");
  await expect(firefox).not.toContainText("temporary installation");
  const base = "/Applications/rs-pass.app/Contents/Resources/extension";
  const packagePath = `${base}/firefox/rs-pass.xpi`;
  await expect(firefox.getByText(packagePath, { exact: true })).toBeVisible();
  await page.getByRole("switch", { name: /Chrome, Edge, Brave/ }).click();
  await expect(chromium.getByText(`${base}/chrome`, { exact: true })).toBeVisible();
  await expect(firefox.getByText(packagePath, { exact: true })).toBeVisible();
  await expectAccessible(page, "Chromium and Firefox installation");
  await firefox.getByRole("button", { name: "Show folder", exact: true }).click();
  await expect.poll(() => mockCalls(page, "extensionShowFolder")).toBe(1);
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await firefox.getByRole("button", { name: "Copy path", exact: true }).click();
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(packagePath);
  await page.getByRole("switch", { name: "Firefox", exact: true }).click();
  await expect(firefox).toHaveCount(0);
  await expect(chromium).toBeVisible();
});

test("Firefox without a signed package explains temporary installation", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("rs-pass:mock-firefox-unsigned", "true"));
  await createVault(page);
  await openSettings(page, "Browser extension");
  await page.getByRole("switch", { name: "Firefox", exact: true }).click();
  const firefox = page.getByRole("region", {
    name: "Install the extension in Firefox",
    exact: true,
  });
  await expect(firefox).toContainText("about:debugging#/runtime/this-firefox");
  await expect(firefox).toContainText("manifest.json");
  await expect(firefox).toContainText("again after restarting Firefox");
  await expect(firefox).not.toContainText("Install Add-on From File");
  await expect(
    firefox.getByText("/Applications/rs-pass.app/Contents/Resources/extension/firefox", {
      exact: true,
    }),
  ).toBeVisible();
});

test("sections: one at a time, deep link from the setup checklist", async ({ page }) => {
  await createVault(page);
  // The mock starts with one paired extension: remove it so the checklist offers the step.
  await openSettings(page, "Browser extension");
  await page.getByRole("button", { name: "Remove" }).click();
  await page.getByRole("link", { name: "Items" }).click();
  await page
    .getByRole("region", { name: /Get started/ })
    .getByRole("button", { name: "Install the browser extension" })
    .click();
  await expect(page.getByRole("heading", { name: "Browser extension" })).toBeInViewport();
  const sections = page.getByRole("navigation", { name: "Settings sections" });
  await expect(sections.getByRole("link", { name: "Browser extension" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await expect(page.getByRole("heading", { name: "Security" })).toHaveCount(0);

  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(sections.getByRole("link", { name: "Security" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await expect(page.getByRole("heading", { name: "Security" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Browser extension" })).toHaveCount(0);
});

test("changes auto-lock and keeps it", async ({ page }) => {
  await createVault(page);
  await page.getByRole("link", { name: "Settings" }).click();
  const idle = page.getByRole("combobox", { name: "Lock after inactivity" });
  await expect(idle).toContainText("15 min");
  await choose(page, "Lock after inactivity", "Never");
  await page.getByRole("link", { name: "Items" }).click();
  await page.getByRole("link", { name: "Settings" }).click();
  await expect(idle).toContainText("Never");
  // Phones only.
  await expect(page.getByRole("combobox", { name: "Lock in the background after" })).toHaveCount(0);
});

test("sync setup: Select all is mixed when only some vaults are picked", async ({ page }) => {
  await createVault(page);
  await openSettings(page, "Vaults");
  await page.getByLabel("New vault name").fill("Work");
  await page.getByRole("button", { name: "Create vault" }).click();
  await settingsSection(page, "Sync");
  const all = page.getByRole("checkbox", { name: "Select all" });
  await expect(all).toHaveAttribute("aria-checked", "true");
  await page.getByRole("button", { name: "Set up sync for Work" }).click();
  await expect(page.getByRole("checkbox", { name: "Personal" })).not.toBeChecked();
  await expect(all).toHaveAttribute("aria-checked", "mixed");
  await expect(all.locator("svg.lucide-minus")).toBeVisible();
});

test("biometric unlock: optional password reminder, off by default", async ({ page }) => {
  await createVault(page, { biometric: true });
  await page.getByRole("link", { name: "Settings" }).click();
  const reminder = page.getByRole("combobox", { name: "Ask for master password periodically" });
  await expect(reminder).toContainText("Off");
  await choose(page, "Ask for master password periodically", "Every 30 days");
  await page.getByRole("switch", { name: "Unlock with Touch ID" }).click();
  await expect(reminder).toHaveCount(0);
});

test.describe("Russian browser locale", () => {
  test.use({ locale: "ru-RU" });

  test("first run is in Russian", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByText("Создайте хранилище")).toBeVisible();
  });
});

test("sync setup: Folder | Server | Direct tabs, one primary button at a time", async ({
  page,
}) => {
  await createVault(page);
  await openSettings(page, "Sync");
  const setup = page.locator("#sync-setup");
  await expect(setup.getByRole("tablist").getByRole("tab")).toHaveText([
    "Folder",
    "Server",
    "Direct",
  ]);
  const primary = setup.locator("button[data-variant=default]:visible");
  const panes: [string, string][] = [
    ["Folder", "Choose sync folder…"],
    ["Server", "Connect to server"],
    ["Direct", "Use direct sync"],
  ];
  for (const [tab, action] of panes) {
    await setup.getByRole("tab", { name: tab }).click();
    await expect(primary).toHaveCount(1);
    await expect(primary).toHaveText(action);
  }
  await setup.getByRole("tab", { name: "Server" }).click();
  await expect(page.locator("#sync-server")).toBeVisible();
});

test("header Sync now: explains when nothing syncs, then syncs every vault", async ({ page }) => {
  await createVault(page);
  const syncNow = page.getByRole("button", { name: "Sync now (Ctrl+Shift+S)" });
  await expect(syncNow).toHaveAttribute("aria-disabled", "true");
  await syncNow.hover();
  await expect(page.getByText("No vault syncs yet. Set it up in Settings → Sync.")).toBeVisible();

  await openSettings(page, "Sync");
  await page.getByRole("button", { name: "Choose sync folder…" }).click();
  await expect(syncNow).toHaveAttribute("aria-disabled", "false");
  await syncNow.click();
  await expect(page.getByText("Synced. Received 0, sent 0.")).toBeVisible();
  await page.keyboard.press("ControlOrMeta+Shift+S");
  await expect(page.getByText("Synced. Received 0, sent 0.")).toHaveCount(2);
});

test("devices of a vault: revoke another one after the master password", async ({ page }) => {
  await createVault(page);
  await openSettings(page, "Sync");
  await page.getByRole("button", { name: "Choose sync folder…" }).click();
  await page.getByRole("button", { name: "Revoke Work laptop…" }).click();
  const dialog = page.getByRole("dialog", { name: "Revoke Work laptop?" });
  await expectAccessible(page, "revoke device");
  await dialog.getByLabel("Master password").fill("wrong password");
  await dialog.getByRole("button", { name: "Revoke", exact: true }).click();
  await expect(dialog.getByText("Wrong password or Secret Key.")).toBeVisible();
  await dialog.getByLabel("Master password").fill(PASSWORD);
  await dialog.getByRole("button", { name: "Revoke", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText("Revoked", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Revoke Work laptop…" })).toHaveCount(0);
});

test("Quick Access shortcut: record, taken, reset, off", async ({ page }) => {
  await createVault(page);
  await page.getByRole("link", { name: "Settings" }).click();
  const sent = () => page.evaluate((key) => localStorage.getItem(key), MOCK_SHORTCUT_SENT_KEY);
  const toggle = page.getByRole("switch", { name: "Quick Access shortcut" });
  const record = page.getByRole("button", { name: "Record" });
  await expect(toggle).toBeChecked();
  await expect(page.getByText("Ctrl+Shift+\\", { exact: true })).toBeVisible();

  await record.click();
  await page.keyboard.press("Control+Alt+P");
  await expect(page.getByText("Ctrl+Alt+P", { exact: true })).toBeVisible();
  expect(await sent()).toBe("CmdOrCtrl+Alt+P");

  // Taken by another app: error, old shortcut stays; the app's Lock shortcut does not fire.
  await page.evaluate((key) => localStorage.setItem(key, "1"), MOCK_SHORTCUT_TAKEN_KEY);
  await record.click();
  await page.keyboard.press("Control+Shift+L");
  await expect(page.getByText(/This shortcut is taken by another app/)).toBeVisible();
  await expect(page.getByText("Ctrl+Alt+P", { exact: true })).toBeVisible();
  await page.evaluate((key) => localStorage.removeItem(key), MOCK_SHORTCUT_TAKEN_KEY);

  await record.click();
  await page.keyboard.press("P");
  await expect(page.getByText("Hold Ctrl, Alt or Shift with the key.")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(record).toHaveAttribute("aria-pressed", "false");

  await page.getByRole("button", { name: "Reset to default" }).click();
  await expect(page.getByText("Ctrl+Shift+\\", { exact: true })).toBeVisible();
  expect(await sent()).toBe("CmdOrCtrl+Shift+Backslash");

  await toggle.click();
  await expect(toggle).not.toBeChecked();
  await expect(record).toHaveCount(0);
  expect(await sent()).toBe("");
});

test.describe("macOS", () => {
  test.use({ userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15" });

  test("Quick Access shortcut in macOS notation; ⌘ is recorded as CmdOrCtrl", async ({ page }) => {
    await createVault(page);
    await page.getByRole("link", { name: "Settings" }).click();
    await expect(page.getByText("⌘⇧\\", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Record" }).click();
    await page.keyboard.press("Meta+Shift+K");
    await expect(page.getByText("⌘⇧K", { exact: true })).toBeVisible();
    const sent = await page.evaluate((key) => localStorage.getItem(key), MOCK_SHORTCUT_SENT_KEY);
    expect(sent).toBe("CmdOrCtrl+Shift+K");
  });
});

test("one filled button per section: the completing action", async ({ page }) => {
  await createVault(page);
  const sections = ["Security", "Appearance", "Account", "Vaults", "Sync"];
  for (const name of [...sections, "Browser extension", "SSH agent", "About"]) {
    await openSettings(page, name);
    await expect(page.getByRole("heading", { level: 2, name, exact: true })).toBeVisible();
    for (const section of await page.locator("[data-slot=section]").all()) {
      const filled = section.locator("[data-slot=button][data-variant=default]:visible");
      const labels = await filled.allInnerTexts();
      expect(labels.length, `${name}: ${labels.join(", ")}`).toBeLessThanOrEqual(1);
    }
  }
});
