import { join } from "node:path";
import { $ } from "@wdio/globals";
import { cli, cliOutput, PASSWORD, scratch, secretKeyOf } from "../harness.ts";
import {
  click,
  createVault,
  definition,
  expectDisabled,
  expectTrashDisabled,
  openItem,
  openSettings,
  settingsSection,
  text,
} from "../ui.ts";

/** Account B on the CLI shares its vault with the app's account as viewer. */
const B_PASSWORD = "e2e member password 43";
const ITEM = "Router admin";

describe("viewer of a vault shared by another account", () => {
  let unlockB = "";
  let unlockApp = "";

  before(async () => {
    unlockApp = `${PASSWORD}\n${await createVault()}\n`;
    unlockB = `${B_PASSWORD}\n${secretKeyOf(cli(["init"], `${B_PASSWORD}\n`))}\n`;
    cli(["vault", "create", "--name", "Home"], unlockB);
    const home = ["--vault", "Home"];
    cli([...home, "add", "login", "--title", ITEM, "--username", "admin", "--generate"], unlockB);
    // Separate spec from `sharing`: the folder picker answers with one folder per session.
    cli([...home, "sync", "attach", join(scratch(), "sync")], unlockB);
  });

  it("B invites the member key from Settings → Account as viewer", async () => {
    // The card shows only the key's ends (the full key is copied); read it from the app's vault.
    const key = cliOutput(["account", "key"], unlockApp, join(scratch(), "data"));
    const memberKey = key.stdout.trim();
    const safetyNumber = key.stderr.match(/safety number: ([\d ]+)/)?.[1]?.trim() ?? "";
    await openSettings("Account");
    const shown = await definition("Member key");
    if (!shown.startsWith(`${memberKey.slice(0, 16)}…${memberKey.slice(-8)}`))
      throw new Error(`member key ${shown} is not ${memberKey}`);
    if ((await definition("Safety number")) !== safetyNumber)
      throw new Error("safety numbers differ");
    cli(
      [
        ...["--vault", "Home", "vault", "share", "--member", memberKey],
        ...["--role", "viewer", "--safety-number", safetyNumber],
      ],
      unlockB,
    );
  });

  it("joins from the shared folder", async () => {
    await settingsSection("Vaults");
    await click("Choose shared folder…");
    await (
      await $('//p[@role="status"][starts-with(normalize-space(), "Joined ")]')
    ).waitForDisplayed();
  });

  it("opens the item read only", async () => {
    await click("Items");
    await openItem(ITEM);
    await (
      await text(
        "Read only: you are a viewer in this vault. Owners of the vault can make you an editor.",
      )
    ).waitForDisplayed();
    await expectDisabled("Edit");
    await expectTrashDisabled();
  });
});
