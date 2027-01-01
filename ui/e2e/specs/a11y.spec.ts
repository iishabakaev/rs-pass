import { expect, type Page, test } from "@playwright/test";
import { expectAccessible, SCHEMES } from "../a11y";
import {
  createVault,
  itemRow,
  MOCK_BIOMETRIC_CANCEL_KEY,
  settingsSection,
  trashOpenItem,
  vaultNav,
} from "../app";

const open = (page: Page, link: string) => page.getByRole("link", { name: link }).click();
const heading = (page: Page, name: string) =>
  expect(page.getByRole("heading", { level: 1, name })).toBeVisible();

// A cold start in dark too: the theme then comes from the media query at load, not a change.
for (const colorScheme of SCHEMES) {
  test.describe(`${colorScheme} theme`, () => {
    test.use({ colorScheme });

    test("first run: create, join, Emergency Kit", async ({ page }) => {
      await page.goto("/");
      await expect(page.getByText("Create your vault")).toBeVisible();
      await expectAccessible(page, "create vault");
      await page.getByRole("button", { name: /Join existing vault/ }).click();
      await expect(page.getByText("Join existing vault", { exact: true })).toBeVisible();
      await expectAccessible(page, "join vault");
      await page.getByRole("tab", { name: "Server" }).click();
      await expectAccessible(page, "join vault from server");
      await page.getByRole("button", { name: "Create a new vault instead" }).click();
      await page.getByLabel("Master password").fill("e2e master password 42");
      await page.getByLabel("Confirm password").fill("e2e master password 42");
      await page.getByRole("button", { name: "Create vault" }).click();
      await expect(page.getByText("Emergency Kit", { exact: true })).toBeVisible();
      await expectAccessible(page, "emergency kit");
      // The vault now exists: leaving the kit for "join" would hide the Secret Key for good.
      await expect(page.getByRole("button", { name: /Join existing vault/ })).toHaveCount(0);
      await page.getByRole("checkbox", { name: "I saved my Secret Key" }).click();
      await page.getByRole("button", { name: "Continue" }).click();
      await expect(page.getByRole("button", { name: "Turn on Touch ID" })).toBeVisible();
      await expectAccessible(page, "biometric offer");
      await page.getByRole("button", { name: "Turn on Touch ID" }).click();
      await page.evaluate((key) => localStorage.setItem(key, "1"), MOCK_BIOMETRIC_CANCEL_KEY);
      await page.getByRole("button", { name: "Lock (Ctrl+Shift+L)" }).click();
      await expect(page.getByRole("status")).toHaveText(
        "Cancelled. Try again or use your master password.",
      );
      await expectAccessible(page, "biometric unlock");
    });
  });
}

test("vault screens", async ({ page }) => {
  await createVault(page);
  await expectAccessible(page, "items");
  await itemRow(page, "GitHub").click();
  await heading(page, "GitHub");
  await expectAccessible(page, "item detail");
  await page.getByRole("button", { name: "Edit" }).click();
  await expect(page.getByLabel("Title")).toBeVisible();
  await expectAccessible(page, "edit item");
  await page.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("button", { name: "New item" }).click();
  await expect(page.getByRole("menuitem", { name: "Login" })).toBeVisible();
  await expectAccessible(page, "new item menu");
  await page.getByRole("menuitem", { name: "Login" }).click();
  await expectAccessible(page, "new login");
  await page.getByRole("button", { name: "Generate" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await expectAccessible(page, "generator dialog");
});

test("history, unsaved changes, trash, toast", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await createVault(page);
  await itemRow(page, "GitHub").click();
  await page.getByRole("button", { name: "Copy Username", exact: true }).click();
  // Hover pauses Sonner's dismissal timer through both scans, including on slow runners.
  const copied = page.getByText("Copied", { exact: true });
  await copied.hover();
  await expectAccessible(page, "toast");
  await expect(copied).toBeVisible();
  await page.mouse.move(0, 0);
  // A toast left under a later dialog's backdrop would fail contrast there.
  await expect(copied).toBeHidden({ timeout: 10_000 });
  await page.getByRole("button", { name: "History" }).click();
  await expect(page.getByRole("dialog", { name: "Version history" })).toBeVisible();
  await expectAccessible(page, "history dialog");
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Edit" }).click();
  await page.getByLabel("Title").fill("GitHub changed");
  await vaultNav(page, "Trash").click();
  await expect(page.getByRole("alertdialog")).toBeVisible();
  await expectAccessible(page, "unsaved changes dialog");
  await page.getByRole("button", { name: "Discard" }).click();
  await vaultNav(page, "All items").click();
  await itemRow(page, "GitHub").click();
  await trashOpenItem(page);
  await vaultNav(page, "Trash").click();
  await itemRow(page, "GitHub").click();
  await expectAccessible(page, "trashed item");
  await page.getByRole("button", { name: "Delete permanently" }).click();
  await expectAccessible(page, "purge dialog");
});

test("tool screens", async ({ page }) => {
  await createVault(page);
  await open(page, "Generator");
  // Copy turns on once a password is generated.
  await expect(page.getByRole("button", { name: "Copy", exact: true })).toBeEnabled();
  await expectAccessible(page, "generator");
  await open(page, "Password health");
  await expectAccessible(page, "health");
  await open(page, "Import & export");
  await expectAccessible(page, "import and export");
});

test("settings, sync and lock", async ({ page }) => {
  await createVault(page);
  await open(page, "Settings");
  await expectAccessible(page, "settings");
  await settingsSection(page, "Sync");
  await expectAccessible(page, "settings sync");
  await page.getByRole("button", { name: "Choose sync folder…" }).click();
  await page.getByRole("button", { name: "Stop syncing…" }).click();
  await expect(page.getByRole("alertdialog")).toBeVisible();
  await expectAccessible(page, "stop syncing dialog");
  await page.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("button", { name: "Lock (Ctrl+Shift+L)" }).click();
  await expect(page.getByText("Unlock vault")).toBeVisible();
  await expectAccessible(page, "unlock");
});

test.describe("reduced motion", () => {
  test.use({ reducedMotion: "reduce" });

  test("dialogs open without animation", async ({ page }) => {
    await createVault(page);
    await itemRow(page, "GitHub").click();
    await page.getByRole("button", { name: "History" }).click();
    const seconds = await page
      .getByRole("dialog", { name: "Version history" })
      .evaluate((d) => Number.parseFloat(getComputedStyle(d).animationDuration));
    expect(seconds).toBeLessThan(0.001);
  });
});
