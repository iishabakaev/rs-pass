import { expect, test } from "@playwright/test";
import { expectAccessible } from "../a11y";
import { createVault, openSettings, PASSWORD, settingsSection } from "../app";

/** The mock backend freezes this account out of vaults joined from this server. */
const FROZEN_SERVER = "https://frozen.test";
const VAULT_ID = "5d1e2f3a-4b5c-4d6e-8f70-1a2b3c4d5e6f";
const NAME = "Vault 5d1e2f3a";

test("frozen owner recreates a shared vault", async ({ page }) => {
  await createVault(page);
  // The account's own vault, from its other device: Settings → Sync.
  await openSettings(page, "Sync");
  await page.getByRole("button", { name: "Get vaults from another device…" }).click();
  const join = page.getByRole("dialog", { name: "Get vaults from another device" });
  await join.getByRole("tab", { name: "Server" }).click();
  await join.getByLabel("Sync server address").fill(FROZEN_SERVER);
  await join.getByLabel("Vault IDs, one per line").fill(VAULT_ID);
  await join.getByRole("button", { name: "Join", exact: true }).click();
  await expect(join.getByRole("status")).toHaveText(`Joined ${NAME}`);
  await expectAccessible(page, "get vaults from another device");
  await join.getByRole("button", { name: "Close" }).click();
  await settingsSection(page, "Vaults");

  await page.getByRole("button", { name: `Sharing for ${NAME}` }).click();
  // The title gains "(archived)" once recreated.
  const dialog = page.getByRole("dialog", { name: new RegExp(`^Sharing: ${NAME}`) });
  await expect(dialog.getByText(/You can no longer change this vault/)).toBeVisible();
  await expectAccessible(page, "frozen vault");
  await dialog.getByRole("button", { name: "Recreate vault…" }).click();
  const confirm = page.getByRole("dialog", { name: `Recreate ${NAME}?` });
  await confirm.getByLabel("Master password").fill(PASSWORD);
  await confirm.getByRole("button", { name: "Recreate", exact: true }).click();
  await expect(dialog.getByText(/^Recreated with 1 item\./)).toBeVisible();
  await expect(dialog.getByText(/^(\d{5} ){5}\d{5}$/)).toBeVisible();
  await expectAccessible(page, "vault recreated");
  await dialog.getByRole("button", { name: "Close" }).click();
  await expect(dialog).toBeHidden();

  await expect(page.getByRole("button", { name: `Rename ${NAME} (archived)` })).toBeVisible();
  await expect(page.getByRole("button", { name: `Rename ${NAME}`, exact: true })).toBeVisible();
  await expect(page.getByText("Read only", { exact: true })).toBeVisible();
});
