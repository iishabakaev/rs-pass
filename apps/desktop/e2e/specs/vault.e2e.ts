import { $, browser } from "@wdio/globals";
import { PASSWORD } from "../harness.ts";
import { alert, click, createVault, fill, heading } from "../ui.ts";

describe("vault", () => {
  it("creates a vault and shows the Emergency Kit", async () => {
    await createVault();
  });

  it("locks, rejects a wrong password, unlocks", async () => {
    await click("Lock (Ctrl+Shift+L)");
    await (await heading("Unlock vault")).waitForDisplayed();
    await fill("Master password", "not the master password");
    await click("Unlock");
    await (await alert()).waitForDisplayed();
    await browser.waitUntil(async () => (await (await alert()).getText()).length > 0);
    await (await heading("Unlock vault")).waitForDisplayed();

    await fill("Master password", PASSWORD);
    await click("Unlock");
    await (await $('[aria-label="Search items"]')).waitForDisplayed();
  });
});
