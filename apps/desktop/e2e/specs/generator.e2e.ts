import { $, browser } from "@wdio/globals";
import { click, createVault } from "../ui.ts";

describe("generator", () => {
  before(async () => {
    await createVault();
  });

  it("generates passwords and passphrases with a strength estimate", async () => {
    await click("Generator");
    const output = await $('[aria-label="Generated value"]');
    await browser.waitUntil(async () => (await output.getText()).length >= 12);
    const first = await output.getText();
    await click("Regenerate");
    await browser.waitUntil(async () => (await output.getText()) !== first);
    await (await $("//p[contains(., 'bits')]")).waitForDisplayed();

    await click("Passphrase");
    await browser.waitUntil(async () => /^\S+(\W\S+){2,}$/.test(await output.getText()));
  });
});
