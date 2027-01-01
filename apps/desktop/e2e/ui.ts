import { $, $$, browser } from "@wdio/globals";
import { PASSWORD } from "./harness.ts";

type Element = WebdriverIO.Element;

/** Selectors by accessible name (visible text or `aria-label`), so no test ids in `ui/`. */
const CLICKABLE = 'self::button or self::a or @role="option" or @role="menuitem" or @role="tab"';

/** Displayed control only: a closed menu or another layout can keep a same-named copy. */
export const control = (name: string): Promise<Element> =>
  browser.waitUntil(
    async () =>
      (await $$(
        `//*[(${CLICKABLE}) and (normalize-space()="${name}" or @aria-label="${name}")]`,
      ).find((el) => el.isDisplayed())) ?? false,
    { timeoutMsg: `no displayed control "${name}"` },
  );

/** Input, textarea or select trigger whose `<label for>` reads `label`. */
export const field = (label: string) => $(`//*[@id=//label[normalize-space()="${label}"]/@for]`);

/** Innermost element with exactly this text (ancestors share it via `normalize-space`). */
export const text = (value: string) =>
  $(`//*[normalize-space()="${value}" and not(*[normalize-space()="${value}"])]`);

export const heading = (value: string) =>
  $(
    `//*[self::h1 or self::h2 or self::h3 or @data-slot="card-title" or @data-slot="dialog-title"][normalize-space()="${value}"]`,
  );

export const alert = () => $('//*[@role="alert"]');

export async function click(name: string): Promise<void> {
  const el = await control(name);
  await el.waitForClickable();
  await el.click();
}

export async function fill(label: string, value: string): Promise<void> {
  const el = await field(label);
  await el.waitForDisplayed();
  await typeInto(el, value);
}

/**
 * Replaces the value with real key events. WebDriver `clearValue` fires no `input` event, so
 * React state keeps the old value.
 */
export async function typeInto(el: Element, value: string): Promise<void> {
  await el.click();
  await browser.keys(["Control", "a"]);
  await browser.keys("Backspace");
  if (value) await el.addValue(value);
}

/** Text content, incl. text WebDriver's visible-text algorithm drops. */
export const textOf = async (el: Element) => String(await el.getProperty("textContent"));

/**
 * base-ui Select labelled by the setting row `id`. Keyboard, not a click on the option:
 * base-ui ignores option clicks without a preceding `pointerdown`, which WebKitWebDriver omits.
 */
export async function choose(labelledBy: string, option: string): Promise<void> {
  await chooseIn(await $(`[aria-labelledby="${labelledBy}"]`), option);
}

/** base-ui Select whose `<label>` (generated id) reads `label`. */
export async function chooseLabelled(label: string, option: string): Promise<void> {
  await chooseIn(
    await $(`//*[@aria-labelledby=//label[normalize-space()="${label}"]/@id]`),
    option,
  );
}

async function chooseIn(trigger: Element, option: string): Promise<void> {
  await trigger.waitForClickable();
  await trigger.click();
  const target = await $(`//*[@role="option"][normalize-space()="${option}"]`);
  await target.waitForDisplayed();
  // Move the highlight towards the target: options before it are preceding siblings.
  const before = await $$(
    `//*[@role="option"][normalize-space()="${option}"]/preceding-sibling::*[@data-highlighted]`,
  ).length;
  await browser.waitUntil(async () => {
    if ((await target.getAttribute("data-highlighted")) !== null) return true;
    await browser.keys(before > 0 ? "ArrowDown" : "ArrowUp");
    return false;
  });
  await browser.keys("Enter");
  await browser.waitUntil(async () => (await textOf(trigger)).includes(option));
}

/**
 * Pastes `value` into the field labelled `label`: one `input` event like a real paste. Typing a
 * member key (~2 kB) key by key takes minutes in WebKitWebDriver.
 */
export async function paste(label: string, value: string): Promise<void> {
  const el = await field(label);
  await el.waitForDisplayed();
  await browser.execute(
    (target, text) => {
      const proto = Object.getPrototypeOf(target) as object;
      Object.getOwnPropertyDescriptor(proto, "value")?.set?.call(target, text);
      target.dispatchEvent(new Event("input", { bubbles: true }));
    },
    el as unknown as HTMLInputElement,
    value,
  );
  await browser.waitUntil(async () => (await el.getValue()) === value);
}

/** Text of the definition (`dd`) for term `term`, e.g. on the Account card. */
export async function definition(term: string): Promise<string> {
  const dd = await $(`//dt[normalize-space()="${term}"]/following-sibling::dd[1]`);
  await dd.waitForDisplayed();
  return (await textOf(dd)).trim();
}

/** Settings, then one of its sections (the e2e window is wide enough for the two-column list). */
export async function openSettings(section: string): Promise<void> {
  await click("Settings");
  await settingsSection(section);
}

/** Another section of the open Settings; waits until it is the current one. */
export async function settingsSection(section: string): Promise<void> {
  const link = await $(`//nav[@aria-label="Settings sections"]//a[normalize-space()="${section}"]`);
  await link.waitForClickable();
  await link.click();
  await browser.waitUntil(async () => (await link.getAttribute("aria-current")) === "page");
}

/** Entry of the open "…" menu; its text may end with a shortcut. */
const menuItem = (name: string) =>
  $(`//*[@role="menuitem"][starts-with(normalize-space(), "${name}")]`);

/** The open item's "Move to trash", last in its "…" menu. */
export async function trashOpenItem(): Promise<void> {
  await click("More actions");
  const item = await menuItem("Move to trash");
  await item.waitForClickable();
  await item.click();
}

/** The open item's "Move to trash" is offered but disabled (read only); closes the menu. */
export async function expectTrashDisabled(): Promise<void> {
  await click("More actions");
  const item = await menuItem("Move to trash");
  await item.waitForDisplayed();
  if ((await item.getAttribute("aria-disabled")) !== "true")
    throw new Error('"Move to trash" should be disabled');
  await browser.keys("Escape");
  await item.waitForDisplayed({ reverse: true });
}

/** Closes the open dialog. */
export async function closeDialog(): Promise<void> {
  await browser.keys("Escape");
  await (await $('//*[@role="dialog"]')).waitForDisplayed({ reverse: true });
}

/** Items sidebar entry; its text includes the item count. */
export async function sidebar(name: string): Promise<void> {
  const link = await $(`//nav[@aria-label="Vault"]//a[.//span[normalize-space()="${name}"]]`);
  await link.waitForClickable();
  await link.click();
}

/** First run in the fresh data dir; returns the Secret Key from the Emergency Kit. */
export async function createVault(): Promise<string> {
  await (await heading("Create your vault")).waitForDisplayed();
  await fill("Master password", PASSWORD);
  await fill("Confirm password", PASSWORD);
  await click("Create vault");
  await (await heading("Emergency Kit")).waitForDisplayed();
  const kit = await $('//dt[normalize-space()="Secret Key"]/following-sibling::dd');
  const secretKey = (await kit.getText()).trim();
  if (!/^RP1(-[A-Z2-7]+){5}$/.test(secretKey)) throw new Error(`bad Secret Key: ${secretKey}`);
  await expectDisabled("Continue");
  await (await text("I saved my Secret Key")).click();
  await click("Continue");
  await (await $('[aria-label="Search items"]')).waitForDisplayed();
  return secretKey;
}

export async function expectDisabled(name: string): Promise<void> {
  if (await (await control(name)).isEnabled()) throw new Error(`"${name}" should be disabled`);
}

/** Open an item from the list by title. */
export async function openItem(title: string): Promise<void> {
  const row = await itemRow(title);
  await row.waitForClickable();
  await row.click();
  await (await heading(title)).waitForDisplayed();
}

/** Row in the main list: the last match, since "Recently used" may list it again above. */
export const itemRow = (title: string) =>
  $(`(//a[@data-item-link][.//span[normalize-space()="${title}"]])[last()]`);
