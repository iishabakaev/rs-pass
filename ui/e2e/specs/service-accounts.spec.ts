import { expect, type Page, test } from "@playwright/test";
import { expectAccessible } from "../a11y";
import { choose, createVault, PASSWORD, settingsSection } from "../app";

async function vaultOnServer(page: Page, name: string): Promise<void> {
  await settingsSection(page, "Vaults");
  await page.getByLabel("New vault name").fill(name);
  await page.getByRole("button", { name: "Create vault" }).click();
  await settingsSection(page, "Sync");
  await page.getByRole("button", { name: `Set up sync for ${name}` }).click();
  await page.getByRole("tab", { name: "Server" }).click();
  await page.locator("#sync-server").fill("https://sync.test");
  await page.getByRole("button", { name: "Connect to server" }).click();
  await expect(page.getByRole("button", { name: `Sync details of ${name}` })).toBeVisible();
}

test("service accounts: create with token once, remove, access log", async ({ page }) => {
  await createVault(page);
  await page.getByRole("link", { name: "Settings" }).click();
  await vaultOnServer(page, "Prod");
  await vaultOnServer(page, "Staging");
  await settingsSection(page, "Vaults");

  await page.getByRole("button", { name: "Sharing for Prod" }).click();
  const sharing = page.getByRole("dialog", { name: "Sharing: Prod" });
  await sharing.getByRole("button", { name: "New service account…" }).click();
  const create = page.getByRole("dialog", { name: "New service account" });
  await create.getByLabel("Name").fill("ci");
  await expectAccessible(page, "new service account");
  const submit = create.getByRole("button", { name: "Create", exact: true });
  await expect(submit).toBeDisabled();
  await create.getByLabel("Master password").fill(PASSWORD);
  await submit.click();
  await expect(create.getByText(/^rsst1-/)).toBeVisible();
  const token = (await create.getByText(/^rsst1-/).textContent()) ?? "";
  await expect(create.getByRole("alert")).toContainText("Shown once");
  await expectAccessible(page, "service account token");
  const done = create.getByRole("button", { name: "Done" });
  await expect(done).toBeDisabled();
  await create.getByRole("checkbox", { name: "I stored the token" }).click();
  await done.click();
  await expect(create).toBeHidden();

  const list = sharing.getByRole("list", { name: "Service accounts" });
  await expect(list.getByText("ci", { exact: true })).toBeVisible();

  await sharing.getByRole("button", { name: "Access log…" }).click();
  const log = page.getByRole("dialog", { name: "Access log: Prod" });
  await expect(log.getByRole("table", { name: "Reads of this vault" })).toBeVisible();
  await expect(log.getByText("Service account ci")).toBeVisible();
  await expectAccessible(page, "access log");
  await choose(page, "Reader", "You");
  await expect(log.getByText("Service account ci")).toBeHidden();
  await log.getByRole("button", { name: "Export CSV" }).click();
  await expect(log.getByRole("status")).toHaveText("Saved as rs-pass-access-log.csv");
  await page.keyboard.press("Escape");
  await expect(log).toBeHidden();

  await list.getByRole("button", { name: "Remove service account ci" }).click();
  const remove = page.getByRole("dialog", { name: "Remove service account ci?" });
  await remove.getByLabel("Master password").fill(PASSWORD);
  await remove.getByRole("button", { name: "Remove", exact: true }).click();
  await expect(list.getByText("Removed", { exact: true })).toBeVisible();
  await sharing.getByRole("button", { name: "Close" }).click();

  await page.getByRole("button", { name: "Sharing for Staging" }).click();
  const staging = page.getByRole("dialog", { name: "Sharing: Staging" });
  await staging.getByRole("button", { name: "Add existing…" }).click();
  const add = page.getByRole("dialog", { name: "Add a service account" });
  await add.getByLabel("Token").fill(token);
  await add.getByLabel("Name in this vault").fill("ci");
  await add.getByLabel("Master password").fill(PASSWORD);
  await expectAccessible(page, "add service account");
  await add.getByRole("button", { name: "Add", exact: true }).click();
  await expect(add.getByText(/^rsst1-/)).toBeVisible();
  await add.getByRole("checkbox", { name: "I stored the token" }).click();
  await add.getByRole("button", { name: "Done" }).click();
  await expect(
    staging.getByRole("list", { name: "Service accounts" }).getByText("ci", { exact: true }),
  ).toBeVisible();
});
