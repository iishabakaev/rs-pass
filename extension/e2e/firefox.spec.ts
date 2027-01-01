import { expect, test } from "@playwright/test";
import type { Browser, Page } from "puppeteer-core";
import { FIREFOX_UUID, launchFirefox } from "./firefox";
import { type Env, LOGIN, setUp, tearDown } from "./harness";

let env: Env | undefined;
let firefox: Browser | undefined;

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  env = await setUp();
  firefox = await launchFirefox(env.scratch, env.data);
});

test.afterAll(async () => {
  await firefox?.close();
  tearDown(env);
});

async function open(url: string): Promise<Page> {
  if (!firefox) throw new Error("no browser");
  const page = await firefox.newPage();
  await page.goto(url);
  return page;
}

/**
 * The load moves the tab into the extension process and Puppeteer's `goto` never settles,
 * although the page object keeps working; so wait for the location instead.
 */
async function openPopup(): Promise<Page> {
  if (!firefox) throw new Error("no browser");
  const page = await firefox.newPage();
  let navigation: unknown;
  page.goto(`moz-extension://${FIREFOX_UUID}/popup.html`).catch((e: unknown) => {
    navigation = e;
  });
  await page
    .waitForFunction(() => location.protocol === "moz-extension:", { timeout: 10_000 })
    .catch((e: unknown) => {
      throw navigation ?? e;
    });
  return page;
}

const value = (page: Page, selector: string) => () =>
  page.$eval(selector, (el) => (el as HTMLInputElement).value);

test("popup pairs with the desktop and searches the vault", async () => {
  const popup = await openPopup();
  await popup.locator("button::-p-text(Pair)").click();
  const search = popup.locator('input[aria-label="Search vault"]').setTimeout(20_000);
  await search.fill("E2E");
  await popup.locator(`::-p-text(${LOGIN.title})`).wait();
  await popup.close();
});

test("inline menu fills username and password", async () => {
  const page = await open(`${env?.origin}/login`);
  await page.locator("input[name=username]").click();
  await page.waitForSelector("rs-pass-menu", { timeout: 10_000 });
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect.poll(value(page, "input[name=username]")).toBe(LOGIN.username);
  await expect.poll(value(page, "input[name=password]")).toBe(LOGIN.password);
  await page.close();
});

test("inline menu fills the one-time code", async () => {
  const page = await open(`${env?.origin}/otp`);
  await page.locator("input[name=code]").click();
  await page.waitForSelector("rs-pass-menu", { timeout: 10_000 });
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect.poll(value(page, "input[name=code]")).toMatch(/^\d{6}$/);
  await page.close();
});

test("passkey registers and signs in through rs-pass", async () => {
  const page = await open(`${env?.origin}/webauthn`);
  const result = async (button: string, output: string) => {
    await page.locator(button).click();
    await new Promise((ok) => setTimeout(ok, 500));
    await page.keyboard.press("Enter");
    await page.waitForFunction((o) => document.querySelector(o)?.textContent, {}, output);
    return JSON.parse((await page.$eval(output, (el) => el.textContent)) ?? "{}");
  };
  const reg = await result("#register", "#reg");
  expect(reg).toMatchObject({ isCredential: true, type: "webauthn.create", origin: env?.origin });
  const auth = await result("#login", "#auth");
  expect(auth).toMatchObject({ id: reg.id, isCredential: true, type: "webauthn.get" });
  await page.close();
});
