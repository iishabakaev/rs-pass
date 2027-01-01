import { expect, type Locator, type Page } from "@playwright/test";

export const PASSWORD = "e2e master password 42";

/** Same key as `ui/src/lib/mock/biometric.ts` `MOCK_BIOMETRIC_CANCEL_KEY`. */
export const MOCK_BIOMETRIC_CANCEL_KEY = "rs-pass:mock-biometric-cancel";

/** Same keys as `ui/src/lib/mock/quick.ts`: shortcut refused as taken; last shortcut sent. */
export const MOCK_SHORTCUT_TAKEN_KEY = "rs-pass:mock-shortcut-taken";
export const MOCK_SHORTCUT_SENT_KEY = "rs-pass:mock-shortcut-sent";

/** Same key as `ui/src/lib/mock/seed.ts`: generated logins seeded after the demo items. */
export const MOCK_EXTRA_ITEMS_KEY = "rs-pass:mock-extra-items";

/** Calls per backend command so far (`countCalls` in `ui/src/lib/mock/backend.ts`). */
export const mockCalls = (page: Page, command: string): Promise<number> =>
  page.evaluate(
    (name) =>
      (globalThis as { rsPassMockCalls?: Record<string, number> }).rsPassMockCalls?.[name] ?? 0,
    command,
  );

/** Fresh mock backend per page load; creating a vault also adds the mock's demo items.
 * `biometric`: answer the biometric unlock offer after the kit with "Turn on" (a string: the
 * button's exact name). */
export async function createVault(
  page: Page,
  { biometric = false }: { biometric?: boolean | string } = {},
): Promise<string> {
  await page.goto("/");
  await expect(page.getByText("Create your vault")).toBeVisible();
  await page.getByLabel("Master password").fill(PASSWORD);
  await page.getByLabel("Confirm password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create vault" }).click();
  await expect(page.getByText("Emergency Kit", { exact: true })).toBeVisible();
  const secretKey = await page.locator("dt", { hasText: "Secret Key" }).locator("+ dd").innerText();
  expect(secretKey).toMatch(/^RP1(-[A-Z2-7]+){5}$/);
  const proceed = page.getByRole("button", { name: "Continue" });
  await expect(proceed).toBeDisabled();
  await page.getByRole("checkbox", { name: "I saved my Secret Key" }).click();
  await proceed.click();
  const answer = typeof biometric === "string" ? biometric : biometric ? /^Turn on/ : "Not now";
  await page.getByRole("button", { name: answer, exact: true }).click();
  await expect(search(page)).toBeVisible();
  return secretKey;
}

export const search = (page: Page) => page.getByRole("searchbox", { name: "Search items" });

/** Row in the main list (the "Recently used" section may list the item again above it). */
export const itemRow = (page: Page, title: string) =>
  page
    .getByRole("region", { name: "Items" })
    .getByRole("list", { name: "All items" })
    .getByRole("link", { name: title });

/** The open item's "Move to trash", last in its "…" menu. */
export async function trashOpenItem(page: Page): Promise<void> {
  await page.getByRole("button", { name: "More actions" }).click();
  await page.getByRole("menuitem", { name: "Move to trash" }).click();
}

export const vaultNav = (page: Page, name: string) =>
  page.getByRole("navigation", { name: "Vault" }).getByRole("link", { name });

/** base-ui Select, labelled by its setting row (the label may change with the language). */
export async function choose(page: Page, setting: string, option: string): Promise<void> {
  const id = await page.getByRole("combobox", { name: setting }).getAttribute("id");
  const select = page.locator(`[id="${id}"]`);
  await select.click();
  await page.getByRole("option", { name: option, exact: true }).click();
  await expect(select).toContainText(option);
}

/** One Settings section from the section list (left column from 1024 px, else the list screen). */
export const settingsSection = (page: Page, section: string) =>
  page
    .getByRole("navigation", { name: "Settings sections" })
    .getByRole("link", { name: section, exact: true })
    .click();

export async function openSettings(page: Page, section: string): Promise<void> {
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await settingsSection(page, section);
}

/** The safety number as shown (groups separated by spaces). */
export const safetyNumber = (scope: Page | Locator) => scope.getByText(/^\d{5}( \d{5}){5}$/);

/** Lines the safety number's groups take: two rows of three on every width. */
export const safetyNumberLines = (number: Locator) =>
  number.evaluate(
    (el) => new Set([...el.children].map((c) => Math.round(c.getBoundingClientRect().top))).size,
  );
