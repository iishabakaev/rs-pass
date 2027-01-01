import { join } from "node:path";
import { type BrowserContext, chromium, expect, test } from "@playwright/test";
import {
  DENIED_PAIR_CODE,
  type Env,
  EXTENSION_DIR,
  EXTENSION_ID,
  installHost,
  LOGIN,
  RULE_LOGINS,
  STEP_LOGINS,
  setUp,
  stepOrigin,
  tearDown,
} from "./harness";
import { focusedPromptButton, promptText, submitLogin } from "./save-prompt";
import { clickToolbarButton, openPopupWindow, TOOLBAR_ARGS } from "./toolbar";

let env: Env | undefined;
let context: BrowserContext;

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  env = await setUp();
  const userDataDir = join(env.scratch, "chromium");
  installHost(userDataDir);
  context = await chromium.launchPersistentContext(userDataDir, {
    channel: "chromium",
    headless: true,
    args: [
      ...TOOLBAR_ARGS,
      `--disable-extensions-except=${EXTENSION_DIR}`,
      `--load-extension=${EXTENSION_DIR}`,
    ],
    env: { ...process.env, RS_PASS_DATA_DIR: env.data },
  });
  if (context.serviceWorkers().length === 0) await context.waitForEvent("serviceworker");
});

test.afterAll(async () => {
  await context?.close();
  tearDown(env);
});

test("popup pairs with the desktop and searches the vault", async () => {
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
  await popup.getByRole("button", { name: "Pair" }).click();
  const search = popup.getByRole("combobox", { name: "Search vault" });
  await expect(search).toBeVisible({ timeout: 20_000 });
  await search.fill("E2E");
  await expect(popup.getByText(LOGIN.title)).toBeVisible();
  await popup.close();
});

test("diagnostics reviews, copies and clears fixed failure codes while offline", async () => {
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
  await expect(popup.getByRole("combobox", { name: "Search vault" })).toBeVisible();
  const failed = await popup.evaluate(() => {
    type Runtime = { runtime: { sendMessage(msg: unknown): Promise<unknown> } };
    const { chrome } = globalThis as unknown as { chrome: Runtime };
    return chrome.runtime.sendMessage({
      type: "bridge",
      method: "copy",
      params: {
        id: "00000000-0000-4000-8000-000000000001",
        field: "password",
      },
    });
  });
  expect(failed).toEqual({ ok: false, error: "not_found" });
  await context.setOffline(true);
  try {
    await popup.getByRole("button", { name: "Diagnostics", exact: true }).click();
    const contents = popup.getByRole("textbox", { name: "Debug info", exact: true });
    await expect(contents).toHaveValue(/request_failed copy not_found/);
    const reviewed = await contents.inputValue();
    expect(reviewed).toContain("EXT-COPY-VAULT-NOTFOUND");
    for (const secret of [
      LOGIN.title,
      LOGIN.username,
      LOGIN.password,
      env?.origin ?? "http://",
      "00000000-0000-4000-8000-000000000001",
    ]) {
      expect(reviewed).not.toContain(secret);
    }
    await popup.getByRole("button", { name: "Copy debug info", exact: true }).click();
    await expect(popup.getByRole("status")).toHaveText("Debug info copied");
    // Paste through a user gesture: no clipboard-read permission is granted to the extension.
    await popup.evaluate(() => {
      const input = document.createElement("textarea");
      input.id = "clipboard-check";
      document.body.append(input);
    });
    const pasted = popup.locator("#clipboard-check");
    await pasted.focus();
    await popup.keyboard.press(process.platform === "darwin" ? "Meta+V" : "Control+V");
    await expect(pasted).toHaveValue(reviewed);
    await popup.getByRole("button", { name: "Clear", exact: true }).click();
    await expect(contents).toHaveValue(/entries: 0 /);
    await expect(popup.getByRole("status")).toHaveText("Debug info cleared");
  } finally {
    await context.setOffline(false);
    await popup.close();
  }
});

test("pairing belongs to the approved installation, not to the extension origin", async () => {
  // Second profile: same extension id and origin, its own installation.
  const profile = join(env?.scratch ?? "", "chromium-2");
  installHost(profile);
  const other = await chromium.launchPersistentContext(profile, {
    channel: "chromium",
    headless: true,
    args: [`--disable-extensions-except=${EXTENSION_DIR}`, `--load-extension=${EXTENSION_DIR}`],
    env: { ...process.env, RS_PASS_DATA_DIR: env?.data ?? "" },
  });
  try {
    if (other.serviceWorkers().length === 0) await other.waitForEvent("serviceworker");
    const popup = await other.newPage();
    await popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
    const bridge = (method: string, params: object) =>
      popup.evaluate(
        ([m, p]) => {
          type Runtime = { runtime: { sendMessage(msg: unknown): Promise<unknown> } };
          const { chrome } = globalThis as unknown as { chrome: Runtime };
          return chrome.runtime.sendMessage({ type: "bridge", method: m, params: p });
        },
        [method, params] as const,
      );
    expect(await bridge("status", {})).toMatchObject({ ok: true, result: { paired: false } });
    // The e2e desktop denies this code, as a user would for a code that doesn't match.
    expect(await bridge("pair", { code: DENIED_PAIR_CODE })).toEqual({
      ok: false,
      error: "pairing_denied",
    });
    expect(await bridge("status", {})).toMatchObject({ ok: true, result: { paired: false } });
    expect(await bridge("search", { query: "E2E" })).toEqual({ ok: false, error: "not_paired" });
  } finally {
    await other.close();
  }
});

test("inline menu fills username and password", async () => {
  const page = await context.newPage();
  await page.goto(`${env?.origin}/login`);
  await page.locator("input[name=username]").click();
  await expect(page.locator("rs-pass-menu")).toBeAttached({ timeout: 10_000 });
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(page.locator("input[name=username]")).toHaveValue(LOGIN.username);
  await expect(page.locator("input[name=password]")).toHaveValue(LOGIN.password);
  await page.close();
});

test("focus handler stays under 2 ms on a page with 500 inputs", async () => {
  const page = await context.newPage();
  await page.goto(`${env?.origin}/many`);
  await page.locator("input[name=username]").click();
  await expect(page.locator("rs-pass-menu")).toBeAttached({ timeout: 10_000 });
  // `focus()` dispatches `focusin` synchronously: the time includes the content script handler.
  const times = await page.evaluate(() =>
    [...document.querySelectorAll("input")].map((el) => {
      const start = performance.now();
      el.focus();
      return performance.now() - start;
    }),
  );
  const sorted = times.toSorted((a, b) => a - b);
  const median = sorted[Math.floor(sorted.length / 2)] ?? Infinity;
  const mean = times.reduce((a, b) => a + b, 0) / times.length;
  console.log(`focus, 500 inputs: median ${median} ms, mean ${mean} ms, max ${sorted.at(-1)} ms`);
  expect(median).toBeLessThan(2);
  await page.close();
});

test("toolbar popup Fill fills the active tab", async () => {
  const page = await context.newPage();
  await page.goto(`${env?.origin}/login`);
  await clickToolbarButton(context, page);
  const popup = await openPopupWindow(context);
  const actions = popup.getByRole("group", { name: `Actions for ${LOGIN.title}` });
  await actions.getByRole("button", { name: "Fill" }).click({ timeout: 15_000 });
  await expect(page.locator("input[name=username]")).toHaveValue(LOGIN.username);
  await expect(page.locator("input[name=password]")).toHaveValue(LOGIN.password);
  await page.close();
});

test("toolbar popup Fill reaches a login form in a cross-origin frame", async () => {
  const page = await context.newPage();
  await page.goto(`${env?.origin}/framed`);
  const frame = page.frameLocator("iframe");
  await expect(frame.locator("input[name=password]")).toBeVisible();
  await clickToolbarButton(context, page);
  const popup = await openPopupWindow(context);
  const actions = popup.getByRole("group", { name: `Actions for ${LOGIN.title}` });
  await actions.getByRole("button", { name: "Fill" }).click({ timeout: 15_000 });
  await expect(frame.locator("input[name=username]")).toHaveValue(LOGIN.username);
  await expect(frame.locator("input[name=password]")).toHaveValue(LOGIN.password);
  await page.close();
});

test("toolbar popup keyboard: ↓ and Enter fill the second login; Fill before copies", async () => {
  const page = await context.newPage();
  await page.goto(`${stepOrigin(env?.origin ?? "")}/login`);
  await clickToolbarButton(context, page);
  const popup = await openPopupWindow(context);
  const options = popup.getByRole("listbox", { name: "Results" }).getByRole("option");
  await expect(options).toHaveCount(STEP_LOGINS.length, { timeout: 15_000 });
  await expect(options.first()).toHaveAttribute("aria-selected", "true");
  const secondShown = (await options.nth(1).textContent()) ?? "";
  const target = STEP_LOGINS.find((s) => secondShown.includes(s.title));
  expect(target).toBeDefined();

  // Tab from the search box: the first row's Fill comes before its copy menu.
  const search = popup.getByRole("combobox", { name: "Search vault" });
  await search.focus();
  await popup.keyboard.press("Tab");
  await expect(popup.getByRole("button", { name: "Fill" }).first()).toBeFocused();
  await popup.keyboard.press("Tab");
  await expect(popup.getByRole("button", { name: /^Copy from / }).first()).toBeFocused();
  // Browsers cap a toolbar popup at 600 px: the results scroll inside it instead.
  const height = await popup.locator("main").evaluate((el) => el.getBoundingClientRect().height);
  expect(height).toBeLessThanOrEqual(600);

  await search.focus();
  await popup.keyboard.press("ArrowDown");
  await expect(options.nth(1)).toHaveAttribute("aria-selected", "true");
  await popup.keyboard.press("Enter");
  await expect(page.locator("input[name=username]")).toHaveValue(target?.username ?? "");
  await expect(page.locator("input[name=password]")).toHaveValue(target?.password ?? "");
  await page.close();
});

test("URL rules decide suggestions: never, exact page, path prefix", async () => {
  const suggested = async (path: string) => {
    const page = await context.newPage();
    await page.goto(`${env?.origin}${path}`);
    await clickToolbarButton(context, page);
    const popup = await openPopupWindow(context);
    const row = (title: string) => popup.getByRole("group", { name: `Actions for ${title}` });
    // The base-domain login matches every page of the origin: the list has loaded.
    await expect(row(LOGIN.title)).toBeVisible({ timeout: 15_000 });
    const shown: string[] = [];
    for (const { title } of RULE_LOGINS) if ((await row(title).count()) > 0) shown.push(title);
    await popup.close();
    await page.close();
    return shown;
  };
  expect(await suggested("/never/")).toEqual([]);
  expect(await suggested("/exact/page")).toEqual(["Rule exact"]);
  expect(await suggested("/exact/page2")).toEqual([]);
  expect(await suggested("/app/settings")).toEqual(["Rule starts-with"]);
  expect(await suggested("/apple")).toEqual([]);
});

test("inline menu fills the one-time code", async () => {
  const page = await context.newPage();
  await page.goto(`${env?.origin}/otp`);
  await page.locator("input[name=code]").click();
  await expect(page.locator("rs-pass-menu")).toBeAttached({ timeout: 10_000 });
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(page.locator("input[name=code]")).toHaveValue(/^\d{6}$/);
  await page.close();
});

test("passkey registers and signs in through rs-pass", async () => {
  const page = await context.newPage();
  const origin = new URL(env?.origin ?? "");
  origin.hostname = "localhost";
  await page.goto(new URL("/webauthn", origin).href);
  await page.locator("#register").click();
  await page.waitForTimeout(500);
  await page.keyboard.press("Enter");
  await expect(page.locator("#reg")).not.toBeEmpty({ timeout: 15_000 });
  const reg = JSON.parse((await page.locator("#reg").textContent()) ?? "{}");
  expect(reg).toMatchObject({ isCredential: true, type: "webauthn.create", origin: origin.origin });

  await page.locator("#login").click();
  await page.waitForTimeout(500);
  await page.keyboard.press("Enter");
  await expect(page.locator("#auth")).not.toBeEmpty({ timeout: 15_000 });
  const auth = JSON.parse((await page.locator("#auth").textContent()) ?? "{}");
  expect(auth).toMatchObject({ id: reg.id, isCredential: true, type: "webauthn.get" });

  await page.locator("#conditional").click();
  await page.locator("#account").click();
  const menu = page.locator("rs-pass-menu");
  await expect.poll(() => promptText(page, "rs-pass-menu")).toContain("Sign in with a passkey");
  const before = await menu.elementHandle();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await page.waitForFunction((previous) => !previous?.isConnected, before);
  await expect.poll(() => promptText(page, "rs-pass-menu")).toContain("alice@e2e");
  await expect(page.locator("#conditional-result")).toBeEmpty();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(page.locator("#conditional-result")).not.toBeEmpty({ timeout: 15_000 });
  expect(JSON.parse(await page.locator("#conditional-result").innerText())).toMatchObject({
    id: reg.id,
    type: "webauthn.get",
    origin: origin.origin,
    isCredential: true,
  });
  await page.close();
});

test("delegated embedded passkeys bind registration and sign-in to both browser origins", async () => {
  const page = await context.newPage();
  const top = env?.origin ?? "";
  await page.goto(`${top}/framed-passkeys`);
  const child = page.frameLocator("iframe");
  const source = await child.locator("#register").evaluate(() => location.origin);
  const approve = async (label: string) => {
    await expect
      .poll(() => promptText(page, "rs-pass-frame-passkey"))
      .toContain(`Form on ${source} embedded in ${top}`);
    await expect.poll(() => focusedPromptButton(page)).toBe("Close");
    await page.keyboard.press("Tab");
    await expect.poll(() => focusedPromptButton(page)).toContain(label);
    await page.keyboard.press("Enter");
  };
  await child.locator("#register").click();
  await approve("Save");
  await expect(child.locator("#reg")).not.toBeEmpty();
  const created = JSON.parse(await child.locator("#reg").innerText());
  expect(created).toMatchObject({ type: "webauthn.create", origin: source, cross: true, top });
  await child.locator("#login").click();
  await approve("framed@e2e");
  await expect(child.locator("#auth")).not.toBeEmpty();
  expect(JSON.parse(await child.locator("#auth").innerText())).toMatchObject({
    type: "webauthn.get",
    id: created.id,
    origin: source,
    cross: true,
    top,
  });
  await child.locator("#conditional").click();
  await child.locator("#account").click();
  await expect(child.locator("rs-pass-menu")).toBeAttached();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await approve("framed@e2e");
  await expect(child.locator("#conditional-result")).not.toBeEmpty();
  expect(JSON.parse(await child.locator("#conditional-result").innerText())).toMatchObject({
    type: "webauthn.get",
    id: created.id,
    origin: source,
    cross: true,
    top,
  });

  await child.locator("#login").click();
  await expect(page.locator("rs-pass-frame-passkey")).toBeAttached();
  await page.locator("iframe").evaluate((frame) => frame.remove());
  await expect(page.locator("rs-pass-frame-passkey")).toHaveCount(0);

  await page.goto(`${top}/blocked-passkeys`);
  const denied = await page
    .frameLocator("iframe")
    .locator("#login")
    .evaluate(async () => {
      try {
        await navigator.credentials.get({
          publicKey: { challenge: new Uint8Array([1]), timeout: 1000 },
        });
      } catch (error) {
        return (error as DOMException).name;
      }
      return "allowed";
    });
  expect(denied).toBe("NotAllowedError");
  await expect(page.locator("rs-pass-frame-passkey")).toHaveCount(0);
  await page.close();
});

test("username-first sign-in offers the item chosen on step 1 first on step 2", async () => {
  const page = await context.newPage();
  await page.goto(`${stepOrigin(env?.origin ?? "")}/step1`);
  await page.locator("input[name=identifier]").click();
  await expect(page.locator("rs-pass-menu")).toBeAttached({ timeout: 10_000 });
  // The second entry: without the remembered item, step 2 would list the other one first.
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  const identifier = page.locator("input[name=identifier]");
  await expect(identifier).not.toHaveValue("");
  const username = await identifier.inputValue();
  const login = STEP_LOGINS.find((l) => l.username === username);
  expect(login, `filled ${username}`).toBeDefined();

  await page.getByRole("button", { name: "Next" }).click();
  await page.waitForURL(/\/step2\?/);
  await page.locator("input[name=Passwd]").click();
  await expect(page.locator("rs-pass-menu")).toBeAttached({ timeout: 10_000 });
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(page.locator("input[name=Passwd]")).toHaveValue(login?.password ?? "-");
  await page.close();
});

test("signup form gets a generated password, then the save prompt", async () => {
  const page = await context.newPage();
  const origin = env?.origin ?? "";
  await page.goto(`${origin}/signup`);
  await page.locator("input[name=email]").fill("gen-user@e2e.test");
  await page.locator("input[name=password]").click();
  await expect(page.locator("rs-pass-menu")).toBeAttached({ timeout: 10_000 });
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  const password = page.locator("input[name=password]");
  await expect(password).toHaveValue(/^.{20}$/);
  const generated = await password.inputValue();
  await expect(page.locator("input[name=password_confirm]")).toHaveValue(generated);

  await page.getByRole("button", { name: "Create account" }).click();
  await page.waitForURL(/\/signup\?/);
  await expect.poll(() => promptText(page), { timeout: 15_000 }).toContain("Save this login for");
  await page.keyboard.press("Enter");
  await expect(page.locator("rs-pass-save-login")).toHaveCount(0);

  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
  const found = await popup.evaluate(() => {
    type Runtime = { runtime: { sendMessage(msg: unknown): Promise<unknown> } };
    const { chrome } = globalThis as unknown as { chrome: Runtime };
    const msg = { type: "bridge", method: "search", params: { query: "gen-user" } };
    return chrome.runtime.sendMessage(msg);
  });
  expect(found).toMatchObject({ ok: true, result: { items: [{ username: "gen-user@e2e.test" }] } });
  await popup.close();
  await page.close();
});

test("embedded inline suggestions fill only after the outer page confirms the target", async () => {
  const page = await context.newPage();
  const top = new URL(env?.origin ?? "");
  top.hostname = "localhost";
  await page.goto(new URL("/framed", top).href);
  const frame = page.frameLocator("iframe");
  await page.bringToFront();
  const field = frame.locator("input[name=password]");
  const source = await field.evaluate(() => location.origin);
  const choose = async () => {
    await field.click();
    const menu = frame.locator("rs-pass-menu");
    await expect(menu).toBeAttached();
    const before = await menu.elementHandle();
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("Enter");
    await before?.waitForElementState("hidden");
    await expect(menu).toBeAttached();
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("Enter");
    await expect.poll(() => focusedPromptButton(page)).toBe("Cancel");
    await expect.poll(() => promptText(page, "rs-pass-frame-confirm")).toContain(source);
    await expect.poll(() => promptText(page, "rs-pass-frame-confirm")).toContain(top.origin);
  };

  await choose();
  await page.keyboard.press("Enter");
  await expect(page.locator("rs-pass-frame-confirm")).toHaveCount(0);
  await expect(field).toHaveValue("");

  await choose();
  await field.evaluate((old) => old.replaceWith(old.cloneNode()));
  await page.keyboard.press("Tab");
  await expect.poll(() => focusedPromptButton(page)).toBe("Fill login");
  await page.keyboard.press("Enter");
  await expect(page.locator("rs-pass-frame-confirm")).toHaveCount(0);
  await expect(field).toHaveValue("");

  await choose();
  await page.keyboard.press("Tab");
  await expect.poll(() => focusedPromptButton(page)).toBe("Fill login");
  await page.keyboard.press("Enter");
  await expect(field).not.toHaveValue("");
  await expect(frame.locator("input[name=username]")).not.toHaveValue("");
  await page.close();
});

test("saves a submitted embedded login only through the top document", async () => {
  const page = await context.newPage();
  const top = new URL(env?.origin ?? "");
  top.hostname = "localhost";
  await page.goto(new URL("/framed", top).href);
  const child = page.frameLocator("iframe");
  const login = child.locator("input[name=username]");
  await login.fill("frame-save-user");
  await child.locator("input[name=password]").fill("rs-pass-frame-fixture");
  const source = await login.evaluate(() => location.origin);
  await child.getByRole("button", { name: "Sign in" }).click();
  await expect
    .poll(() => promptText(page))
    .toContain(`Form on ${source} embedded in ${top.origin}`);
  await expect(child.locator("rs-pass-save-login")).toHaveCount(0);
  await expect.poll(() => focusedPromptButton(page)).toBe("Save");
  await page.keyboard.press("Enter");
  await expect(page.locator("rs-pass-save-login")).toHaveCount(0);

  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
  await popup.getByRole("combobox", { name: "Search vault" }).fill("frame-save-user");
  await expect(popup.getByText("frame-save-user", { exact: false }).first()).toBeVisible();
  await popup.close();
  await page.close();
});

test("offers to save a new login after submit, then to update a changed password", async () => {
  const page = await context.newPage();
  const origin = env?.origin ?? "";
  await submitLogin(page, origin, "new-user", "first-pass");
  await expect.poll(() => promptText(page), { timeout: 15_000 }).toContain("Save this login for");
  await page.keyboard.press("Enter");
  await expect(page.locator("rs-pass-save-login")).toHaveCount(0);

  await submitLogin(page, origin, "new-user", "first-pass");
  await page.waitForTimeout(1500);
  expect(await promptText(page)).toBe("");

  await submitLogin(page, origin, "new-user", "second-pass");
  await expect.poll(() => promptText(page), { timeout: 15_000 }).toContain("Update the password");
  await page.keyboard.press("Enter");
  await expect(page.locator("rs-pass-save-login")).toHaveCount(0);
  await submitLogin(page, origin, "new-user", "second-pass");
  await page.waitForTimeout(1500);
  expect(await promptText(page)).toBe("");
  await page.close();
});

test("never asks again on a site marked never, nor for forms without a password", async () => {
  const page = await context.newPage();
  const origin = env?.origin ?? "";
  await page.goto(`${origin}/otp`);
  await page.locator("input[name=code]").fill("123456");
  await page.getByRole("button", { name: "Verify" }).click();
  await page.waitForURL(/\/otp\?/);
  await page.waitForTimeout(1500);
  expect(await promptText(page)).toBe("");

  await submitLogin(page, origin, "other-user", "pass-1");
  await expect.poll(() => promptText(page), { timeout: 15_000 }).toContain("Never for this site");
  await expect.poll(() => focusedPromptButton(page)).toBe("Save");
  await page.keyboard.press("Tab");
  await expect.poll(() => focusedPromptButton(page)).toBe("Never for this site");
  await page.keyboard.press("Enter");
  await expect(page.locator("rs-pass-save-login")).toHaveCount(0);
  await submitLogin(page, origin, "third-user", "pass-2");
  await page.waitForTimeout(1500);
  expect(await promptText(page)).toBe("");
  await page.close();
});
