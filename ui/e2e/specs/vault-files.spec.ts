import { expect, test } from "@playwright/test";
import { expectAccessible } from "../a11y";
import { createVault, openSettings, PASSWORD, settingsSection } from "../app";

test("backup and restore a vault, delete a vault from the server", async ({ page }) => {
  await createVault(page);
  await openSettings(page, "Vaults");

  await page.getByRole("button", { name: "Back up Personal" }).click();
  await expect(
    page.getByText(/^Backup saved as Personal \d{4}-\d{2}-\d{2}\.rspass$/),
  ).toBeVisible();

  await page.getByRole("button", { name: "Restore from backup…" }).click();
  const restore = page.getByRole("dialog", { name: "Restore a vault from a backup?" });
  await expect(restore).toContainText("before-restore");
  await expectAccessible(page, "restore warning");
  await restore.getByLabel("Master password").fill(PASSWORD);
  await restore.getByRole("button", { name: "Choose backup…" }).click();
  const result = page.getByRole("status").filter({ hasText: "Local file restored for Personal." });
  await expect(result).toContainText("vault.rspass.before-restore");
  await expect(result).toContainText("only copy of unsent edits");

  await page.getByLabel("New vault name").fill("Team");
  await page.getByRole("button", { name: "Create vault" }).click();
  await settingsSection(page, "Sync");
  await page.getByRole("button", { name: "Set up sync for Team" }).click();
  await page.getByRole("tab", { name: "Server" }).click();
  await page.locator("#sync-server").fill("https://sync.test");
  await page.getByRole("button", { name: "Connect to server" }).click();
  await page.getByRole("button", { name: "Delete from server…" }).click();
  const warn = page.getByRole("alertdialog", { name: "Delete Team from the server?" });
  await expect(warn).toContainText("cannot be undone");
  await expectAccessible(page, "delete from server warning");
  await warn.getByRole("button", { name: "Continue" }).click();
  const confirm = page.getByRole("dialog", { name: "Delete Team from the server for good?" });
  await confirm.getByLabel("Master password").fill("wrong password");
  await confirm.getByRole("button", { name: "Delete from server" }).click();
  await expect(confirm.getByText("Wrong password or Secret Key.")).toBeVisible();
  await confirm.getByLabel("Master password").fill(PASSWORD);
  await confirm.getByRole("button", { name: "Delete from server" }).click();
  await expect(confirm).toBeHidden();
  await expect(page.getByRole("button", { name: "Connect to server" })).toBeVisible();
});
