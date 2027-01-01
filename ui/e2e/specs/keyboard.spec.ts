import { expect, type Locator, type Page, test } from "@playwright/test";
import { createVault, itemRow, PASSWORD, search } from "../app";

const isFocused = (target: Locator) => target.evaluate((el) => el === document.activeElement);

/** Presses Tab until `target` has focus; fails if it is not reachable in `max` steps. */
async function tabTo(page: Page, target: Locator, max = 40): Promise<void> {
  for (let i = 0; i < max; i++) {
    if (await isFocused(target)) return;
    await page.keyboard.press("Tab");
  }
  expect(await isFocused(target), `not reachable by Tab: ${target}`).toBe(true);
}

test("keyboard only: create, browse, dialog focus, lock, unlock", async ({ page }) => {
  await page.goto("/");

  await test.step("create the vault", async () => {
    await tabTo(page, page.getByLabel("Master password"));
    await page.keyboard.type(PASSWORD);
    await tabTo(page, page.getByLabel("Confirm password"));
    await page.keyboard.type(PASSWORD);
    await tabTo(page, page.getByRole("button", { name: "Create vault" }));
    await page.keyboard.press("Enter");
    await tabTo(page, page.getByRole("checkbox", { name: "I saved my Secret Key" }));
    await page.keyboard.press("Space");
    await tabTo(page, page.getByRole("button", { name: "Continue" }));
    await page.keyboard.press("Enter");
    await tabTo(page, page.getByRole("button", { name: "Not now" }));
    await page.keyboard.press("Enter");
    await expect(search(page)).toBeVisible();
  });

  await test.step("search and open an item", async () => {
    await tabTo(page, search(page));
    await page.keyboard.type("GitHub");
    const row = page.getByRole("region", { name: "Items" }).getByRole("link", { name: "GitHub" });
    await tabTo(page, row);
    await page.keyboard.press("Enter");
    await expect(page.getByRole("heading", { level: 1, name: "GitHub" })).toBeVisible();
  });

  await test.step("dialog traps focus and returns it on close", async () => {
    const history = page.getByRole("button", { name: "History" });
    await tabTo(page, history);
    // Icon-only buttons name themselves in a tooltip on keyboard focus.
    await expect(page.locator("[data-slot=tooltip-content][data-open]")).toHaveText("History");
    await page.keyboard.press("Enter");
    const dialog = page.getByRole("dialog", { name: "Version history" });
    await expect(dialog).toBeVisible();
    // Base UI traps focus with guard elements beside the dialog that redirect on the next frame
    // (hence two frames); the page behind (#root) must never get focus.
    for (let i = 0; i < 8; i++) {
      await page.keyboard.press("Tab");
      const behind = await page.evaluate(async () => {
        await new Promise((frame) => requestAnimationFrame(() => requestAnimationFrame(frame)));
        return document.getElementById("root")?.contains(document.activeElement);
      });
      expect(behind, `Tab ${i + 1} left the dialog`).toBe(false);
    }
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(history).toBeFocused();
  });

  await test.step("lock with the shortcut, unlock with the keyboard", async () => {
    await page.keyboard.press("Control+Shift+L");
    const password = page.getByLabel("Master password");
    await expect(password).toBeVisible();
    await tabTo(page, password);
    await page.keyboard.type(PASSWORD);
    await page.keyboard.press("Enter");
    await expect(search(page)).toBeVisible();
  });
});

test("app shortcuts: new item, find, settings, rail screens; hints in OS notation", async ({
  page,
}) => {
  await createVault(page);
  const mac = await page.evaluate(() => /Mac|iPhone|iPad/.test(navigator.userAgent));
  const mod = mac ? "Meta" : "Control";
  await page.keyboard.press(`${mod}+N`);
  await expect(page.getByRole("menuitem", { name: "Login" })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.keyboard.press(`${mod}+F`);
  await expect(search(page)).toBeFocused();
  await page.keyboard.press(`${mod}+Comma`);
  await expect(page.getByRole("navigation", { name: "Settings sections" })).toBeVisible();
  await page.keyboard.press(`${mod}+2`);
  await expect(page).toHaveURL(/\/generator/);
  await page.keyboard.press(`${mod}+1`);
  await expect(page).toHaveURL(/\/items/);
  await expect(page.getByRole("button", { name: /^Lock \((⌘⇧L|Ctrl\+Shift\+L)\)$/ })).toBeVisible();
});

test("the open row has the brand bar; a hovered row only a tint", async ({ page }) => {
  await createVault(page);
  await itemRow(page, "GitHub").click();
  await expect(page.getByRole("heading", { level: 1, name: "GitHub" })).toBeVisible();
  const rows = page.locator("[data-item-link]").locator("..");
  await rows.filter({ hasText: "Example Mail" }).hover();
  const styles = await rows.evaluateAll((els) =>
    els.map((el) => ({
      title: el.querySelector("[data-item-link]")?.textContent ?? "",
      bar: getComputedStyle(el).boxShadow.includes("inset"),
      background: getComputedStyle(el).backgroundColor,
    })),
  );
  const barred = styles.filter((r) => r.bar);
  expect(barred.map((r) => r.title)).toEqual([expect.stringMatching(/^GitHub/)]);
  const hovered = styles.find((r) => r.title.startsWith("Example Mail"));
  expect(hovered?.background).not.toBe(barred[0]?.background);
});
