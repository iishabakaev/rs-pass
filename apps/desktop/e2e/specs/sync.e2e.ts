import { readdirSync } from "node:fs";
import { join } from "node:path";
import { cli, PASSWORD, scratch } from "../harness.ts";
import {
  click,
  closeDialog,
  control,
  createVault,
  fill,
  itemRow,
  openSettings,
  settingsSection,
  text,
} from "../ui.ts";

const FROM_CLI = "Added on the CLI device";
const WORK_FROM_CLI = "Work item from the CLI device";
const FAMILY_FROM_CLI = "Family item from the CLI device";

describe("folder sync", () => {
  let secretKey = "";
  const unlock = () => `${PASSWORD}\n${secretKey}\n`;

  before(async () => {
    secretKey = await createVault();
  });

  it("attaches a folder (picker answered by RS_PASS_E2E_SYNC_FOLDER)", async () => {
    await openSettings("Sync");
    await click("Choose sync folder…");
    await (await text(join(scratch(), "sync"))).waitForDisplayed();
  });

  it("shows an item a CLI device added after Sync now", async () => {
    cli(["sync", "join", join(scratch(), "sync")], unlock());
    cli(["add", "login", "--title", FROM_CLI, "--username", "cli", "--generate"], unlock());
    cli(["sync"], unlock());

    await click("Sync now");
    await click("Items");
    await (await itemRow(FROM_CLI)).waitForDisplayed();
  });

  it("puts a second vault in the same folder; header Sync now syncs both", async () => {
    await openSettings("Vaults");
    await fill("New vault name", "Work");
    await click("Create vault");
    await settingsSection("Sync");
    await click("Set up sync for Work");
    await click("Choose sync folder…");
    await (await control("Sync details of Work")).waitForDisplayed();

    const personal = cli(["sync", "status"], unlock()).match(/^vault (\S+)/m)?.[1];
    const work = readdirSync(join(scratch(), "sync")).find((d) => d !== personal);
    if (!personal || !work) throw new Error("expected one subfolder per vault");
    cli(["vault", "join", join(scratch(), "sync", work)], unlock());
    cli(
      [
        "--vault",
        work,
        "add",
        "login",
        "--title",
        WORK_FROM_CLI,
        "--username",
        "cli",
        "--generate",
      ],
      unlock(),
    );
    cli(["sync", "--all"], unlock());

    await click("Sync now (Ctrl+Shift+S)");
    await click("Items");
    await (await itemRow(WORK_FROM_CLI)).waitForDisplayed();
  });

  it("joins every new vault of the folder in one step", async () => {
    const folder = join(scratch(), "sync");
    const family = cli(["vault", "create", "--name", "Family"], unlock()).trim();
    cli(["--vault", "Family", "sync", "attach", folder], unlock());
    cli(
      [
        ...["--vault", "Family", "add", "login", "--title", FAMILY_FROM_CLI],
        ...["--username", "cli", "--generate"],
      ],
      unlock(),
    );
    cli(["--vault", "Family", "sync"], unlock());

    // Every vault here syncs, so the dialog's folder button is the only one.
    await openSettings("Sync");
    await click("Get vaults from another device…");
    await click("Choose sync folder…");
    await (await text(`Joined Vault ${family.slice(0, 8)}`)).waitForDisplayed();
    await closeDialog();
    await click("Items");
    await (await itemRow(FAMILY_FROM_CLI)).waitForDisplayed();
  });
});
