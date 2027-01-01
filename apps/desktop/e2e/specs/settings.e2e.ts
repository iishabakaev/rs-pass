import { $, browser } from "@wdio/globals";
import {
  choose,
  click,
  createVault,
  heading,
  openSettings,
  settingsSection,
  textOf,
} from "../ui.ts";

describe("settings", () => {
  before(async () => {
    await createVault();
  });

  it("changes auto-lock and keeps it", async () => {
    await openSettings("Security");
    await choose("auto-lock", "30 min");
    await click("Items");
    await openSettings("Security");
    const autoLock = await $('[aria-labelledby="auto-lock"]');
    await browser.waitUntil(async () => (await textOf(autoLock)).includes("30 min"));
  });

  it("switches the UI to Russian", async () => {
    await settingsSection("Appearance");
    await choose("language", "Русский");
    await (await heading("Настройки")).waitForDisplayed();
    await (await $('[aria-label="Записи"]')).waitForDisplayed();
    await choose("language", "English");
    await (await heading("Settings")).waitForDisplayed();
  });
});
