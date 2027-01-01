import { $ } from "@wdio/globals";
import {
  chooseLabelled,
  click,
  control,
  createVault,
  fill,
  heading,
  itemRow,
  openItem,
  openSettings,
  sidebar,
} from "../ui.ts";

const PERSONAL = "Personal login";
const WORK = "Work login";

async function addLogin(title: string, vault?: string): Promise<void> {
  await click("New item");
  await click("Login");
  if (vault) await chooseLabelled("Vault", vault);
  await fill("Title", title);
  await click("Save");
  await (await heading(title)).waitForDisplayed();
}

/** Vault badge under the open item's title. */
const badge = (title: string, vault: string) =>
  $(`//h1[normalize-space()="${title}"]/following-sibling::p//*[normalize-space()="${vault}"]`);

async function expectRows(shown: string[], hidden: string[]): Promise<void> {
  for (const title of shown) await (await itemRow(title)).waitForDisplayed();
  for (const title of hidden) await (await itemRow(title)).waitForDisplayed({ reverse: true });
}

describe("several vaults", () => {
  before(async () => {
    await createVault();
    await addLogin(PERSONAL);
  });

  it("creates a second vault in Settings → Vaults", async () => {
    await openSettings("Vaults");
    await fill("New vault name", "Work");
    await click("Create vault");
    await (await control("Rename Work")).waitForDisplayed();
  });

  it("creates an item in the second vault", async () => {
    await click("Items");
    await addLogin(WORK, "Work");
    await (await badge(WORK, "Work")).waitForDisplayed();
  });

  it("filters the list by vault in the sidebar", async () => {
    await sidebar("Work");
    await expectRows([WORK], [PERSONAL]);
    await sidebar("Personal");
    await expectRows([PERSONAL], [WORK]);
    await sidebar("All vaults");
    await expectRows([PERSONAL, WORK], []);
  });

  it("moves an item to the other vault", async () => {
    await openItem(PERSONAL);
    await click("Move to vault");
    await (await heading(`Move “${PERSONAL}” to another vault`)).waitForDisplayed();
    await click("Move");
    await (await heading(`Move “${PERSONAL}” to another vault`)).waitForDisplayed({
      reverse: true,
    });
    await (await badge(PERSONAL, "Work")).waitForDisplayed();
    await sidebar("Work");
    await expectRows([PERSONAL, WORK], []);
    await sidebar("Personal");
    await expectRows([], [PERSONAL, WORK]);
  });
});
