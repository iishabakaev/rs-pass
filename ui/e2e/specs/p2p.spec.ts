import { expect, test } from "@playwright/test";
import { expectAccessible } from "../a11y";
import { createVault, openSettings, PASSWORD, search } from "../app";

const OFFER = `rspair1-${"q".repeat(60)}`;

test("existing device: direct sync and pairing offer with QR code", async ({ page }) => {
  await createVault(page);
  await openSettings(page, "Sync");
  await page.getByRole("tab", { name: "Direct" }).click();
  await page.getByRole("button", { name: "Use direct sync" }).click();
  await expect(page.getByText("Direct (P2P)")).toBeVisible();
  await expectAccessible(page, "direct sync attached");

  await page.evaluate(() => {
    (globalThis as { rsPassMockManualPairing?: boolean }).rsPassMockManualPairing = true;
  });
  await page.getByRole("button", { name: "Add a device…" }).click();
  const add = page.getByRole("dialog", { name: "Add a device" });
  await expectAccessible(page, "add a device");
  await add.getByRole("button", { name: "Pairing offer for Personal" }).click();
  const dialog = page.getByRole("dialog", { name: "Pair Personal with your other device" });
  await expect(dialog.getByRole("img", { name: "QR code of the pairing offer" })).toBeVisible();
  await expect(dialog.getByText(/^rspair1-/)).toBeVisible();
  await expect(dialog.getByRole("timer")).toHaveText(/Valid for 4:5\d|Valid for 5:00/);
  await expectAccessible(page, "pairing offer");

  await page.evaluate(() => window.dispatchEvent(new Event("rs-pass:mock-connect")));
  await expect(dialog.getByText("482 917")).toBeVisible();
  await expect(dialog.getByText(/Confirm in the system dialog/)).toBeVisible();
  await expectAccessible(page, "pairing code");
  // No approve button in the webview: the mock stands in for the native dialog.
  await expect(dialog.getByRole("button", { name: "Same code" })).toHaveCount(0);
  await page.evaluate(() => window.dispatchEvent(new Event("rs-pass:mock-approve")));
  await expect(dialog.getByText(/^Paired\./)).toBeVisible();
});

test("new device: join directly from an offer", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: /Join existing vault/ }).click();
  await page.getByRole("tab", { name: "Direct" }).click();
  await expectAccessible(page, "join direct");
  await page.getByLabel("Pairing offer").fill(OFFER);
  await page.getByRole("button", { name: "Connect" }).click();
  await expect(page.getByText("482 917")).toBeVisible();
  await expectAccessible(page, "join direct code");
  await page.getByRole("button", { name: "Same code" }).click();
  await page.getByLabel("Master password").fill(PASSWORD);
  await page.getByRole("button", { name: "Join vault" }).click();
  await expect(search(page)).toBeVisible();
});
