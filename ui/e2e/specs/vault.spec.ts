import { expect, type Page, test } from "@playwright/test";
import { createVault, MOCK_BIOMETRIC_CANCEL_KEY, PASSWORD, search } from "../app";

const brandMark = (page: Page) => page.getByRole("img", { name: "rs-pass" });

test("create vault: Show reveals the master password, Hide masks it again", async ({ page }) => {
  await page.goto("/");
  await expect(brandMark(page)).toBeVisible();
  const password = page.getByLabel("Master password");
  await password.fill(PASSWORD);
  await expect(password).toHaveAttribute("type", "password");
  await page.getByRole("button", { name: "Show" }).first().click();
  await expect(password).toHaveAttribute("type", "text");
  await expect(password).toBeFocused();
  await page.getByRole("button", { name: "Hide" }).click();
  await expect(password).toHaveAttribute("type", "password");
  await page.getByRole("button", { name: "Show" }).first().click();
  await page.getByLabel("Confirm password").focus();
  await expect(password).toHaveAttribute("type", "password");
});

test("create vault: errors wait until the field loses focus", async ({ page }) => {
  await page.goto("/");
  const password = page.getByLabel("Master password");
  await password.fill("short");
  await expect(page.getByText("Use at least 12 characters.")).toHaveCount(0);
  await password.press("Tab");
  await expect(page.getByRole("alert")).toHaveText("Use at least 12 characters.");
  await password.fill(PASSWORD);
  const confirm = page.getByLabel("Confirm password");
  await confirm.fill("e2e");
  await expect(page.getByText("Passwords do not match.")).toHaveCount(0);
  await page.getByRole("button", { name: "Create vault" }).click();
  await expect(page.getByText("Passwords do not match.")).toBeVisible();
  await expect(page.getByText("Use at least 12 characters.")).toHaveCount(0);
  await confirm.fill(PASSWORD);
  await expect(page.getByText("Passwords do not match.")).toHaveCount(0);
});

test.describe("phone 390×844", () => {
  test.use({
    viewport: { width: 390, height: 844 },
    permissions: ["clipboard-read", "clipboard-write"],
  });

  test("Emergency Kit: the key wraps between groups only, Copy Secret Key", async ({ page }) => {
    await page.goto("/");
    await page.getByLabel("Master password").fill(PASSWORD);
    await page.getByLabel("Confirm password").fill(PASSWORD);
    await page.getByRole("button", { name: "Create vault" }).click();
    const key = page.locator("dt", { hasText: "Secret Key" }).locator("+ dd");
    // Every hyphen-separated group is laid out on one line (one client rect).
    const split = await key.evaluate((dd) => {
      const text = dd.firstChild as Text;
      const lines = new Set<number>();
      let broken = false;
      let at = 0;
      for (const group of (text.data ?? "").split("-")) {
        const range = document.createRange();
        range.setStart(text, at);
        range.setEnd(text, at + group.length);
        const rects = [...range.getClientRects()].filter((r) => r.width > 0);
        if (new Set(rects.map((r) => Math.round(r.top))).size !== 1) broken = true;
        for (const r of rects) lines.add(Math.round(r.top));
        at += group.length + 1;
      }
      return { broken, lines: lines.size };
    });
    expect(split.broken).toBe(false);
    expect(split.lines).toBeLessThanOrEqual(2);
    await expect(
      page.getByText("Identifies your account to a sync server. Not secret."),
    ).toBeVisible();
    await page.getByRole("button", { name: "Copy Secret Key" }).click();
    await expect
      .poll(() => page.evaluate(() => navigator.clipboard.readText()))
      .toBe(await key.innerText());
  });
});

test("locks, rejects a wrong password, unlocks", async ({ page }) => {
  await createVault(page);
  await page.getByRole("button", { name: "Lock (Ctrl+Shift+L)" }).click();
  await expect(page.getByText("Unlock vault")).toBeVisible();
  await expect(brandMark(page)).toBeVisible();
  const password = page.getByLabel("Master password");
  await password.fill("not the master password");
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(page.getByRole("alert")).toHaveText("Wrong master password.");
  await expect(password).toBeFocused();
  await page.getByRole("button", { name: "New device? Enter Secret Key" }).click();
  await password.fill("not the master password");
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(page.getByRole("alert")).toHaveText("Wrong master password or Secret Key.");
  await page.getByLabel("Master password").fill(PASSWORD);
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(search(page)).toBeVisible();
});

test("forgot master password: start over sets the vaults aside, then first run", async ({
  page,
}) => {
  await createVault(page);
  await page.getByRole("button", { name: "Lock (Ctrl+Shift+L)" }).click();
  await page.getByRole("button", { name: "Forgot master password?" }).click();
  await expect(page.getByRole("alertdialog")).toContainText(
    "Nobody can recover the master password",
  );
  await page.getByRole("button", { name: "Start over" }).click();
  await expect(page.getByText(/^Old vaults moved to /)).toBeVisible();
  await expect(page.getByRole("button", { name: /Join existing vault/ })).toBeVisible();
  await createVault(page);
  await expect(search(page)).toBeVisible();
});

test("unlock takes the Secret Key in lowercase with spaces", async ({ page }) => {
  const secretKey = await createVault(page);
  await page.getByRole("button", { name: "Lock (Ctrl+Shift+L)" }).click();
  await page.getByLabel("Master password").fill(PASSWORD);
  await page.getByRole("button", { name: "New device? Enter Secret Key" }).click();
  await page.getByLabel("Secret Key").fill(secretKey.toLowerCase().replaceAll("-", " "));
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(search(page)).toBeVisible();
});

test("biometric unlock: offered after the kit, asked at once when locked", async ({ page }) => {
  const cancel = (on: boolean) =>
    page.evaluate(
      ([key, set]) => (set ? localStorage.setItem(key, "1") : localStorage.removeItem(key)),
      [MOCK_BIOMETRIC_CANCEL_KEY, on] as const,
    );
  await createVault(page, { biometric: true });
  const lock = page.getByRole("button", { name: "Lock (Ctrl+Shift+L)" });
  await cancel(true);
  await lock.click();
  // Asked at once: the mock's "cancelled" answer shows without a click.
  await expect(
    page
      .getByRole("status")
      .filter({ hasText: "Cancelled. Try again or use your master password." }),
  ).toBeVisible();
  await expect(page.getByLabel("Master password")).toHaveCount(0);
  await cancel(false);
  await page.getByRole("button", { name: "Unlock with Touch ID" }).click();
  await expect(search(page)).toBeVisible();

  await cancel(true);
  await lock.click();
  await page.getByRole("button", { name: "Use master password" }).click();
  await page.getByLabel("Master password").fill(PASSWORD);
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(search(page)).toBeVisible();
});
