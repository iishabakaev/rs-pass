import { $, browser } from "@wdio/globals";
import {
  click,
  control,
  createVault,
  field,
  fill,
  heading,
  itemRow,
  openItem,
  sidebar,
  text,
  trashOpenItem,
  typeInto,
} from "../ui.ts";

const TITLE = "E2E Login";
const RENAMED = "E2E Login renamed";

/** The live code sits in an `.sr-only` span; getText() skips invisible text. */
const totpShown = () =>
  browser.execute(() =>
    [...document.querySelectorAll(".sr-only")].some((el) => /^\d{6}$/.test(el.textContent ?? "")),
  );

describe("items", () => {
  let generated = "";

  before(async () => {
    await createVault();
  });

  it("adds a login with a generated password and TOTP secret", async () => {
    await click("New item");
    await click("Login");
    await fill("Title", TITLE);
    await fill("Username", "e2e-user");
    await click("Generate");
    await (await heading("Generate password")).waitForDisplayed();
    await click("Use");
    // The closing dialog's backdrop intercepts clicks until it is gone.
    await (await heading("Generate password")).waitForDisplayed({ reverse: true });
    const password = await field("Password");
    await browser.waitUntil(async () => (await password.getValue()).length >= 12);
    generated = await password.getValue();
    await fill("One-time password secret", "JBSWY3DPEHPK3PXP");
    await click("Save");
    await (await heading(TITLE)).waitForDisplayed();
    await browser.waitUntil(totpShown);
    await (await itemRow(TITLE)).waitForDisplayed();
  });

  it("finds the login by search", async () => {
    const search = await $('[aria-label="Search items"]');
    await typeInto(search, "E2E Log");
    await (await itemRow(TITLE)).waitForDisplayed();
    await typeInto(search, "zzzz-no-such-item");
    await (await text("No matches for “zzzz-no-such-item”.")).waitForDisplayed();
    await typeInto(search, "");
    await (await itemRow(TITLE)).waitForDisplayed();
  });

  it("reveals the password", async () => {
    await openItem(TITLE);
    await click("Reveal Password");
    await (await text(generated)).waitForDisplayed();
    await click("Hide Password");
    await (await text(generated)).waitForDisplayed({ reverse: true });
  });

  it("edits, then restores the earlier version from history", async () => {
    await click("Edit");
    await fill("Title", RENAMED);
    await click("Save");
    await (await heading(RENAMED)).waitForDisplayed();
    await click("History");
    await (await heading("Version history")).waitForDisplayed();
    const version = await $(`//li[.//p[normalize-space()="${TITLE}"]]//button`);
    await version.waitForClickable();
    await version.click();
    await (await heading(TITLE)).waitForDisplayed();
  });

  it("duplicates without earlier versions", async () => {
    const copy = `Copy of ${TITLE}`;
    await click("More actions");
    await click("Duplicate");
    await (await heading("Duplicate item?")).waitForDisplayed();
    await click("Duplicate");
    await (await heading(copy)).waitForDisplayed();
    await click("History");
    await (await text("No earlier versions.")).waitForDisplayed();
    await browser.keys("Escape");
    await (await heading("Version history")).waitForDisplayed({ reverse: true });
    await trashOpenItem();
    await (await itemRow(copy)).waitForDisplayed({ reverse: true });
    await sidebar("Trash");
    await openItem(copy);
    await click("Delete permanently");
    await (await heading(`Delete “${copy}” permanently?`)).waitForDisplayed();
    await click("Delete");
    await (await itemRow(copy)).waitForDisplayed({ reverse: true });
    await sidebar("All items");
    await openItem(TITLE);
  });

  it("moves to trash, restores, purges", async () => {
    await trashOpenItem();
    await (await itemRow(TITLE)).waitForDisplayed({ reverse: true });
    await sidebar("Trash");
    await openItem(TITLE);
    await click("Restore");
    await (await control("More actions")).waitForDisplayed();
    await sidebar("All items");
    await (await itemRow(TITLE)).waitForDisplayed();

    await openItem(TITLE);
    await trashOpenItem();
    await (await itemRow(TITLE)).waitForDisplayed({ reverse: true });
    await sidebar("Trash");
    await openItem(TITLE);
    await click("Delete permanently");
    await (await heading(`Delete “${TITLE}” permanently?`)).waitForDisplayed();
    await click("Delete");
    await (await itemRow(TITLE)).waitForDisplayed({ reverse: true });
    await (await text("Trash is empty.")).waitForDisplayed();
  });
});
