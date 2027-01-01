import { join } from "node:path";
import { $ } from "@wdio/globals";
import { cli, PASSWORD, scratch, secretKeyOf } from "../harness.ts";
import { click, fill, itemRow, openSettings, text } from "../ui.ts";

const BEFORE = "Added before the rekey";
const AFTER = "Added after the rekey";

const banner = () =>
  $(
    '//*[@role="alert"][contains(normalize-space(), "Your Secret Key was changed on another device")]',
  );

/** The CLI is the account's first device; the app joins it, then the CLI rekeys. */
describe("Secret Key changed on another device", () => {
  let oldKey = "";
  let newKey = "";

  before(() => {
    oldKey = secretKeyOf(cli(["init"], `${PASSWORD}\n`));
    const unlock = `${PASSWORD}\n${oldKey}\n`;
    cli(["add", "login", "--title", BEFORE, "--username", "cli", "--generate"], unlock);
    cli(["sync", "attach", join(scratch(), "sync")], unlock);
  });

  it("joins the CLI's vault from the sync folder on first run", async () => {
    await click("Already use rs-pass on another device? Join existing vault");
    await click("Choose sync folder…");
    await (await text(join(scratch(), "sync"))).waitForDisplayed();
    await fill("Master password", PASSWORD);
    await fill("Secret Key", oldKey);
    await click("Join vault");
    await (await itemRow(BEFORE)).waitForDisplayed();
  });

  it("shows the banner after the CLI rekeys", async () => {
    newKey = secretKeyOf(cli(["account", "rekey", "--yes"], `${PASSWORD}\n${oldKey}\n`));
    // Background sync: the folder watcher, at the latest the 60 s timer.
    await (await banner()).waitForDisplayed({ timeout: 120_000 });
  });

  it("joins again with the new Secret Key", async () => {
    await click("Join again…");
    await fill("Master password", PASSWORD);
    await fill("New Secret Key", newKey);
    await click("Join again");
    await (await banner()).waitForDisplayed({ reverse: true });
    await (await itemRow(BEFORE)).waitForDisplayed();
  });

  it("syncs with the CLI under the new key", async () => {
    const unlock = `${PASSWORD}\n${newKey}\n`;
    cli(["add", "login", "--title", AFTER, "--username", "cli", "--generate"], unlock);
    cli(["sync"], unlock);
    await openSettings("Sync");
    await click("Sync now");
    await click("Items");
    await (await itemRow(AFTER)).waitForDisplayed();
  });
});
