import { expect, type Page, test } from "@playwright/test";
import { choose, createVault } from "../app";

const TITLE = "Websites login";
const website = (page: Page, n: number) =>
  page.getByLabel(new RegExp(`^Website ${n}( \\(primary\\))?$`));

test("login websites: rule per URL, primary first, default rule from Settings", async ({
  page,
}) => {
  await createVault(page);
  await page.getByRole("button", { name: "New item" }).click();
  await page.getByRole("menuitem", { name: "Login" }).click();
  await page.getByLabel("Title", { exact: true }).fill(TITLE);

  await test.step("one row to start, base domain by default", async () => {
    await website(page, 1).fill("https://a.example");
    const rule = page.getByRole("combobox", { name: "Match rule of website 1" });
    await expect(rule.locator("[data-slot=select-value]")).toHaveText("Base domain");
    // "(default)" marks the option in the list, not the chosen value.
    await rule.click();
    await expect(page.getByRole("option", { name: "Base domain (default)" })).toBeVisible();
    await page.keyboard.press("Escape");
  });

  await test.step("add, pick rules, warn on regex, remove, make primary", async () => {
    await page.getByRole("button", { name: "Add website" }).click();
    await website(page, 2).fill("https://b.example/app");
    await choose(page, "Match rule of website 2", "Starts with");
    await page.getByRole("button", { name: "Add website" }).click();
    await website(page, 3).fill("^https://c\\.example/.*$");
    await choose(page, "Match rule of website 3", "Regular expression");
    await expect(page.getByText(/^Advanced: the whole page address/)).toBeVisible();
    await page.getByRole("button", { name: "Remove website 3" }).click();
    await expect(website(page, 3)).toHaveCount(0);
    await page.getByRole("button", { name: "Make website 2 primary" }).click();
    await expect(page.getByLabel("Website 1 (primary)")).toHaveValue("https://b.example/app");
  });

  await test.step("saved in that order with their rules", async () => {
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("heading", { level: 1, name: TITLE })).toBeVisible();
    const sites = page.getByRole("list", { name: "Websites" }).getByRole("listitem");
    await expect(sites).toHaveCount(2);
    await expect(sites.nth(0)).toContainText("https://b.example/app");
    await expect(sites.nth(0)).toContainText("Starts with");
    await expect(sites.nth(1)).toContainText("Base domain");
    await page.getByRole("button", { name: "Edit" }).click();
    await expect(page.getByRole("combobox", { name: "Match rule of website 1" })).toContainText(
      "Starts with",
    );
    await page.getByRole("button", { name: "Cancel" }).click();
  });

  await test.step("new websites follow the default rule in Settings", async () => {
    await page.getByRole("link", { name: "Settings" }).click();
    await choose(page, "Match new websites by", "Host");
    await page.getByRole("link", { name: "Items" }).click();
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByRole("menuitem", { name: "Login" }).click();
    await expect(
      page
        .getByRole("combobox", { name: "Match rule of website 1" })
        .locator("[data-slot=select-value]"),
    ).toHaveText("Host");
  });
});

test.describe("phone 390×844", () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test("website rows: rule under the address, nothing overflows", async ({ page }) => {
    await createVault(page);
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByRole("menuitem", { name: "Login" }).click();
    await website(page, 1).fill("https://github.com/login/very/long/path");
    await expect(
      page
        .getByRole("combobox", { name: "Match rule of website 1" })
        .locator("[data-slot=select-value]"),
    ).toHaveText("Base domain");
    const row = page.getByRole("group", { name: "Websites" }).getByRole("listitem").first();
    const overflow = await row.evaluate((el) => el.scrollWidth - el.clientWidth);
    expect(overflow).toBe(0);
    const input = await website(page, 1).boundingBox();
    expect(input?.width).toBeGreaterThan(300);
  });
});
