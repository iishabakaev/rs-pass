import { expect, test } from "@playwright/test";
import { createVault, itemRow, search, trashOpenItem, vaultNav } from "../app";

const TITLE = "E2E Login";
const RENAMED = "E2E Login renamed";

test("login lifecycle: generate, TOTP, search, reveal, history, trash", async ({ page }) => {
  await createVault(page);
  const heading = (name: string) => page.getByRole("heading", { level: 1, name });
  let generated = "";

  await test.step("add a login with a generated password and TOTP secret", async () => {
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByRole("menuitem", { name: "Login" }).click();
    await page.getByLabel("Title").fill(TITLE);
    await page.getByLabel("Username", { exact: true }).fill("e2e-user");
    await page.getByRole("button", { name: "Generate" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Use" }).click();
    const password = page.getByLabel("Password", { exact: true });
    await expect(password).toHaveValue(/.{12,}/);
    generated = await password.inputValue();
    await page.getByLabel("One-time password secret").fill("JBSWY3DPEHPK3PXP");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(heading(TITLE)).toBeVisible();
    await expect(page.getByText(/^\d{6}$/)).toBeAttached();
    await expect(itemRow(page, TITLE)).toBeVisible();
  });

  await test.step("search", async () => {
    await search(page).fill("E2E Log");
    await expect(itemRow(page, TITLE)).toBeVisible();
    await expect(itemRow(page, "GitHub")).toBeHidden();
    await search(page).fill("zzzz");
    await expect(page.getByText("No matches for “zzzz”.")).toBeVisible();
    const clear = page.getByRole("button", { name: "Clear search" });
    await clear.click();
    await expect(search(page)).toHaveValue("");
    await expect(search(page)).toBeFocused();
    await expect(itemRow(page, "GitHub")).toBeVisible();
    await expect(clear).toBeHidden();
    await search(page).fill("zzzz-no-such-item");
    await search(page).press("Escape");
    await expect(search(page)).toHaveValue("");
    await expect(itemRow(page, TITLE)).toBeVisible();
  });

  await test.step("reveal the password", async () => {
    await itemRow(page, TITLE).click();
    await page.getByRole("button", { name: "Reveal Password" }).click();
    await expect(page.getByText(generated, { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Hide Password" }).click();
    await expect(page.getByText(generated, { exact: true })).toBeHidden();
  });

  await test.step("edit, then restore the earlier version", async () => {
    await page.getByRole("button", { name: "Edit" }).click();
    await page.getByLabel("Title").fill(RENAMED);
    await page.getByRole("button", { name: "Save" }).click();
    await expect(heading(RENAMED)).toBeVisible();
    await page.getByRole("button", { name: "History" }).click();
    const history = page.getByRole("dialog", { name: "Version history" });
    await history.getByRole("listitem").filter({ hasText: TITLE }).getByRole("button").click();
    await expect(heading(TITLE)).toBeVisible();
  });

  await test.step("hide the login from locked suggestions", async () => {
    await page.getByRole("button", { name: "Edit" }).click();
    const hide = page.getByRole("switch", { name: "Hide while locked" });
    await expect(hide).not.toBeChecked();
    await hide.click();
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByRole("button", { name: "Edit" }).click();
    await expect(page.getByRole("switch", { name: "Hide while locked" })).toBeChecked();
    await page.getByRole("button", { name: "Cancel" }).click();
  });

  await test.step("one-time password from a QR code screenshot", async () => {
    await page.getByRole("button", { name: "Edit" }).click();
    await page.getByRole("button", { name: "Scan QR code from image" }).click();
    await expect(page.getByLabel("One-time password secret")).toHaveValue(/^otpauth:\/\/totp\//);
    await page.getByRole("button", { name: "Cancel" }).click();
    const discard = page.getByRole("button", { name: "Discard" });
    if (await discard.isVisible()) await discard.click();
  });

  await test.step("trash, restore, purge", async () => {
    await trashOpenItem(page);
    await expect(itemRow(page, TITLE)).toBeHidden();
    await vaultNav(page, "Trash").click();
    await itemRow(page, TITLE).click();
    await page.getByRole("button", { name: "Restore" }).click();
    await expect(page.getByRole("button", { name: "More actions" })).toBeVisible();
    await vaultNav(page, "All items").click();
    await expect(itemRow(page, TITLE)).toBeVisible();

    await itemRow(page, TITLE).click();
    await trashOpenItem(page);
    await vaultNav(page, "Trash").click();
    await itemRow(page, TITLE).click();
    await page.getByRole("button", { name: "Delete permanently" }).click();
    await page.getByRole("alertdialog").getByRole("button", { name: "Delete" }).click();
    await expect(itemRow(page, TITLE)).toBeHidden();
    await expect(page.getByText("Trash is empty.")).toBeVisible();
  });
});

test("Passkeys lists the logins holding a passkey, with a count", async ({ page }) => {
  await createVault(page);
  const passkeys = vaultNav(page, "Passkeys");
  // The demo GitHub login holds the only passkey.
  await expect(passkeys).toContainText("1");
  await passkeys.click();
  await expect(passkeys).toHaveAttribute("aria-current", "page");
  await expect(itemRow(page, "GitHub")).toBeVisible();
  await expect(itemRow(page, "Example Mail")).toBeHidden();
  await itemRow(page, "GitHub").click();
  await trashOpenItem(page);
  await expect(page.getByText("No logins with passkeys.")).toBeVisible();
  await expect(passkeys).toBeVisible();
});

test("delete a passkey after confirming; History brings it back", async ({ page }) => {
  await createVault(page);
  await itemRow(page, "GitHub").click();
  const section = page.locator("section", { has: page.getByRole("heading", { name: "Passkeys" }) });
  await expect(section).toContainText("github.com");
  await expect(section).toContainText("Octo Dev (octo-dev)");
  const remove = page.getByRole("button", { name: "Delete passkey for github.com" });

  await remove.click();
  const confirm = page.getByRole("alertdialog");
  await expect(confirm).toContainText("create a new one on the site with the browser extension");
  await confirm.getByRole("button", { name: "Cancel" }).click();
  await expect(section).toBeVisible();

  await remove.click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Delete" }).click();
  await expect(section).toBeHidden();
  await expect(vaultNav(page, "Passkeys")).toHaveCount(0);

  await page.getByRole("button", { name: "History" }).click();
  const history = page.getByRole("dialog", { name: "Version history" });
  await history.getByRole("listitem").first().getByRole("button").click();
  await expect(section).toContainText("github.com");
  await expect(vaultNav(page, "Passkeys")).toContainText("1");
});

test("move to trash, then Undo from the toast", async ({ page }) => {
  await createVault(page);
  await itemRow(page, "GitHub").click();
  await page.getByRole("button", { name: "More actions" }).click();
  const trash = page.getByRole("menu").getByRole("menuitem").last();
  await expect(trash).toHaveText(/^Move to trash/);
  await trash.click();
  await expect(itemRow(page, "GitHub")).toBeHidden();
  await page.getByRole("button", { name: "Undo" }).click();
  await expect(itemRow(page, "GitHub")).toBeVisible();

  // Ctrl/Cmd+Backspace (Ctrl: the UA is Windows) does the same, but not while typing in a field.
  await itemRow(page, "GitHub").click();
  await expect(page.getByRole("heading", { level: 1, name: "GitHub" })).toBeVisible();
  await page.getByRole("searchbox", { name: "Search items" }).fill("Git");
  await page.keyboard.press("Control+Backspace");
  await expect(itemRow(page, "GitHub")).toBeVisible();
  await page.getByRole("heading", { level: 1, name: "GitHub" }).click();
  await page.keyboard.press("Control+Backspace");
  await expect(itemRow(page, "GitHub")).toBeHidden();
});

test.describe("item form at 1280×800", () => {
  test.use({ viewport: { width: 1280, height: 800 } });

  test("Save stays in view; Ctrl+Enter saves", async ({ page }) => {
    await createVault(page);
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByRole("menuitem", { name: "Login" }).click();
    await expect(page.getByRole("button", { name: "Save" })).toBeInViewport();
    await page.getByLabel("Title").fill("Saved by keyboard");
    await page.getByLabel("Title").press("Control+Enter");
    await expect(page.getByRole("heading", { level: 1, name: "Saved by keyboard" })).toBeVisible();
    await expect(itemRow(page, "Saved by keyboard")).toBeVisible();
  });
});
