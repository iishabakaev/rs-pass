import { join } from "node:path";
import { browser } from "@wdio/globals";
import { cli, cliOutput, PASSWORD, scratch, secretKeyOf } from "../harness.ts";
import {
  chooseLabelled,
  click,
  closeDialog,
  control,
  createVault,
  fill,
  heading,
  openSettings,
  paste,
  settingsSection,
  text,
} from "../ui.ts";

/** Account B: another person, on the CLI. */
const B_PASSWORD = "e2e member password 43";
const SHARED = "Shared with the family";

describe("sharing a vault with another account", () => {
  let unlockB = "";
  let memberKey = "";
  let safetyNumber = "";

  before(async () => {
    await createVault();
    unlockB = `${B_PASSWORD}\n${secretKeyOf(cli(["init"], `${B_PASSWORD}\n`))}\n`;
    const key = cliOutput(["account", "key"], unlockB);
    memberKey = key.stdout.trim();
    safetyNumber = key.stderr.match(/safety number: ([\d ]+)/)?.[1]?.trim() ?? "";
    if (!memberKey.startsWith("rsmk1-") || !safetyNumber) throw new Error("no member key");
  });

  it("creates Family with an item and syncs it through a folder", async () => {
    await openSettings("Vaults");
    await fill("New vault name", "Family");
    await click("Create vault");
    await (await control("Sharing for Family")).waitForDisplayed();

    await click("Items");
    await click("New item");
    await click("Login");
    await chooseLabelled("Vault", "Family");
    await fill("Title", SHARED);
    await click("Save");
    await (await heading(SHARED)).waitForDisplayed();

    await openSettings("Sync");
    await click("Set up sync for Family");
    await click("Choose sync folder…");
    await (await text(join(scratch(), "sync"))).waitForDisplayed();
  });

  it("invites B's member key after comparing safety numbers", async () => {
    await settingsSection("Vaults");
    await click("Sharing for Family");
    await (await heading("Sharing: Family")).waitForDisplayed();
    await paste("Member key", memberKey);
    await click("Check key");
    // Same digits as `rs-pass account key` printed for B.
    await (await text(safetyNumber)).waitForDisplayed();
    await (await text("The safety numbers match")).click();
    await chooseLabelled("Role", "Editor");
    await fill("Master password", PASSWORD);
    await click("Invite");
    await (await text("Invited. The invite is published on the next sync.")).waitForDisplayed();
    await closeDialog();
    await click("Sync now (Ctrl+Shift+S)");
  });

  it("B joins Family on the CLI and sees the item", async () => {
    const folder = join(scratch(), "sync");
    // The invite reaches the folder with the sync just started; until then B is no member.
    await browser.waitUntil(
      () => {
        try {
          cli(["vault", "join", folder, "--name", "Family"], unlockB);
          return true;
        } catch {
          return false;
        }
      },
      { interval: 1_000 },
    );
    const list = cli(["--vault", "Family", "list"], unlockB);
    if (!list.includes(SHARED)) throw new Error(`B does not see the item:\n${list}`);
  });
});
