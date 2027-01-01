import { expect, test } from "@playwright/test";
import { expectAccessible } from "../a11y";
import {
  choose,
  createVault,
  openSettings,
  PASSWORD,
  safetyNumber,
  safetyNumberLines,
} from "../app";

const KEY = `rsmk1-${"a".repeat(40)}`;
/** How the members list shortens `KEY`. */
const MEMBER = "rsmk1-aaaa…aaaa";
const VAULT_ID = "0b6c1a52-3f0e-4a5e-9d0e-6f2b8c7d1e4a";
const JOINED = "Vault 0b6c1a52";

test("shared vaults: invite, change role, remove, join from a server", async ({ page }) => {
  await createVault(page);
  await openSettings(page, "Vaults");
  await page.getByLabel("New vault name").fill("Family");
  await page.getByRole("button", { name: "Create vault" }).click();
  await page.getByRole("button", { name: "Sharing for Family" }).click();
  const dialog = page.getByRole("dialog", { name: "Sharing: Family" });
  await expect(dialog.getByText("You", { exact: true })).toBeVisible();
  await expectAccessible(page, "sharing dialog");

  await dialog.getByLabel("Member key").fill(KEY);
  await dialog.getByRole("button", { name: "Check key" }).click();
  await expect(safetyNumber(dialog)).toBeVisible();
  expect(await safetyNumberLines(safetyNumber(dialog))).toBe(2);
  await expectAccessible(page, "safety number check");
  const invite = dialog.getByRole("button", { name: "Invite", exact: true });
  await expect(invite).toBeDisabled();
  await dialog.getByRole("checkbox", { name: "The safety numbers match" }).click();
  await choose(page, "Role", "Viewer");
  await expect(invite).toBeDisabled();
  await dialog.getByLabel("Master password").fill(PASSWORD);
  await invite.click();
  const role = dialog.getByRole("combobox", { name: `Role of ${MEMBER}` });
  await expect(role).toContainText("Viewer");
  await expect(dialog.getByLabel("Member key")).toHaveValue("");

  // The role applies only after the password: the select keeps "Viewer" until then.
  await role.click();
  await page.getByRole("option", { name: "Editor", exact: true }).click();
  const roleChange = page.getByRole("dialog", { name: `Make ${MEMBER} Editor?` });
  await roleChange.getByLabel("Master password").fill("wrong password");
  await roleChange.getByRole("button", { name: "Change role" }).click();
  await expect(roleChange.getByText("Wrong password or Secret Key.")).toBeVisible();
  await roleChange.getByLabel("Master password").fill(PASSWORD);
  await roleChange.getByRole("button", { name: "Change role" }).click();
  await expect(roleChange).toBeHidden();
  await expect(role).toContainText("Editor");
  await dialog.getByRole("button", { name: `Remove ${MEMBER}` }).click();
  const confirm = page.getByRole("dialog", { name: `Remove ${MEMBER} from this vault?` });
  await expect(confirm).toContainText("change the passwords");
  await expectAccessible(page, "remove member");
  await confirm.getByLabel("Master password").fill(PASSWORD);
  await confirm.getByRole("button", { name: "Remove", exact: true }).click();
  await expect(dialog.getByText("Removed", { exact: true })).toBeVisible();
  await expect(role).toBeHidden();
  await dialog.getByRole("button", { name: "Close" }).click();
  await expect(dialog).toBeHidden();

  const join = page.getByRole("region", { name: "Join a vault shared with you" });
  // Direct uses the separate offer for an already invited member.
  await expect(join.getByRole("tab", { name: "Direct" })).toBeVisible();
  await join.getByRole("tab", { name: "Server" }).click();
  await join.getByLabel("Sync server address").fill("https://sync.test");
  await join.getByLabel("Vault IDs, one per line").fill(VAULT_ID);
  await expectAccessible(page, "join shared vault");
  await join.getByRole("button", { name: "Join", exact: true }).click();
  await expect(join.getByRole("status")).toHaveText(`Joined ${JOINED}`);
  await expect(page.getByRole("button", { name: `Rename ${JOINED}` })).toBeVisible();

  await page.getByRole("button", { name: `Sharing for ${JOINED}` }).click();
  const joined = page.getByRole("dialog", { name: `Sharing: ${JOINED}` });
  await expect(joined.getByText(/Only owners/)).toBeVisible();
  await expect(joined.getByLabel("Member key")).toBeHidden();
  await expect(joined.getByRole("button", { name: "Leave vault…" })).toBeVisible();
  await expectAccessible(page, "joined vault sharing");
});
