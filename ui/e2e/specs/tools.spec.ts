import { expect, type Page, test } from "@playwright/test";
import { expectAccessible } from "../a11y";
import { createVault } from "../app";

const open = (page: Page, link: string) => page.getByRole("link", { name: link }).click();

async function newItem(page: Page, kind: string, title: string, fields: Record<string, string>) {
  await page.getByRole("button", { name: "New item" }).click();
  await page.getByRole("menuitem", { name: kind }).click();
  await page.getByLabel("Title", { exact: true }).fill(title);
  for (const [label, value] of Object.entries(fields)) await page.getByLabel(label).fill(value);
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("heading", { level: 1, name: title })).toBeVisible();
}

test("health: insecure site and card findings, dismiss and restore", async ({ page }) => {
  await createVault(page);
  await newItem(page, "Login", "Router", { "Website 1 (primary)": "http://192.168.1.1" });
  await newItem(page, "Card", "Old card", { "Expiry (MM/YYYY)": "01/2020" });
  await open(page, "Password health");
  await expect(page.getByRole("heading", { name: "Not secure (http)" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Expired cards" })).toBeVisible();
  await expectAccessible(page, "health with findings");
  // Weak findings name the score like the strength meter (seeded "hunter2": score 2).
  const weak = page.locator("section", { has: page.getByRole("heading", { name: "Weak" }) });
  await expect(weak.getByRole("link", { name: /Example Mail/ })).toContainText("Fair");
  await expect(weak).not.toContainText("/4");

  await page.getByRole("button", { name: "Dismiss for Router" }).click();
  await expect(page.getByText("Hidden until you use “Restore dismissed” below.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Not secure (http)" })).toHaveCount(0);
  await page.getByRole("button", { name: "Undo" }).click();
  await expect(page.getByRole("heading", { name: "Not secure (http)" })).toBeVisible();
  await page.getByRole("button", { name: "Dismiss for Router" }).click();
  await expect(page.getByRole("heading", { name: "Not secure (http)" })).toHaveCount(0);
  await page.getByRole("button", { name: "Restore dismissed (1)" }).click();
  await page.getByRole("button", { name: "Restore for Router" }).click();
  await expect(page.getByRole("heading", { name: "Not secure (http)" })).toBeVisible();
});

test("import: preview, then skip what is already in the vault", async ({ page }) => {
  await createVault(page);
  await open(page, "Import & export");
  const choose = page.getByRole("button", { name: "Choose file…" });
  const preview = page.getByRole("region", { name: "Import preview" });

  await choose.click();
  await page.getByRole("button", { name: "Preview" }).click();
  await expect(preview).toContainText("1 item in the file");
  await expect(preview).toContainText("1 login");
  await expectAccessible(page, "import preview");
  await page.getByRole("button", { name: "Import", exact: true }).click();
  await expect(page.getByText("Imported 1 item")).toBeVisible();

  await choose.click();
  await page.getByRole("button", { name: "Preview" }).click();
  await expect(preview).toContainText("1 item is already in the vault");
  await expect(page.getByRole("checkbox", { name: "Skip duplicates" })).toBeChecked();
  await page.getByRole("button", { name: "Import", exact: true }).click();
  await expect(page.getByText("1 duplicate skipped")).toBeVisible();
});

test("import: a skipped duplicate brings its passkey to the login in the vault", async ({
  page,
}) => {
  await createVault(page);
  await page.getByRole("button", { name: "New item" }).click();
  await page.getByRole("menuitem", { name: "Login" }).click();
  await page.getByLabel("Title", { exact: true }).fill("Imported bank");
  await page.getByLabel("Username", { exact: true }).fill("me@example.com");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Imported bank" })).toBeVisible();

  await open(page, "Import & export");
  await page.getByRole("button", { name: "Choose file…" }).click();
  await page.getByRole("button", { name: "Preview" }).click();
  await expect(
    page.getByText("Their 1 new passkey will be added to the matching login."),
  ).toBeVisible();
  await page.getByRole("button", { name: "Import", exact: true }).click();
  await expect(
    page.getByText("1 duplicate skipped, 1 passkey of them added to the matching login"),
  ).toBeVisible();

  await open(page, "Items");
  await page
    .getByRole("link", { name: /^Imported bank/ })
    .first()
    .click();
  const passkeys = page.locator("section", {
    has: page.getByRole("heading", { name: "Passkeys" }),
  });
  await expect(passkeys).toContainText("bank.example.com");
});

test("import: drop hint, overlay while dragging, the dropped file opens Import", async ({
  page,
}) => {
  type Drag = { rsPassMockDrag: { enter: () => void; drop: () => void } };
  await createVault(page);
  await open(page, "Import & export");
  await expect(page.getByText("or drop the file anywhere in this window")).toBeVisible();
  await open(page, "Items");
  await page.evaluate(() => (window as unknown as Drag).rsPassMockDrag.enter());
  const overlay = page.getByRole("status").filter({ hasText: "Drop to import" });
  await expect(overlay).toBeVisible();
  await expectAccessible(page, "file dragged over the window");
  await page.evaluate(() => (window as unknown as Drag).rsPassMockDrag.drop());
  await expect(overlay).toBeHidden();
  await expect(page.getByText("dropped_export.json")).toBeVisible();
});

test("generator history: masked, revealed and copied by index, then cleared", async ({
  page,
  context,
}) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await createVault(page);
  await open(page, "Generator");
  const generated = page.getByLabel("Generated value");
  // The value fills in after the first generate call; reading it earlier gives "".
  await expect(generated).not.toHaveText("");
  const value = (await generated.textContent()) ?? "";
  // One filled button: Copy completes the page; Regenerate is secondary.
  await expect(page.locator("[data-slot=button][data-variant=default]:visible")).toHaveText([
    "Copy",
  ]);
  await page.getByRole("button", { name: "Copy", exact: true }).click();
  const row = page.getByRole("listitem").filter({ hasText: `${value.length} characters` });
  await expect(row).toBeVisible();
  await expect(row).not.toContainText(value);
  await page.getByRole("button", { name: "Reveal value 1" }).click();
  await expect(row).toContainText(value);
  await expectAccessible(page, "generator history");
  await page.getByRole("button", { name: "Copy value 1" }).click();
  await page.getByRole("button", { name: "Clear history" }).click();
  await expect(page.getByText("Nothing yet. Copied or used values appear here.")).toBeVisible();
});
