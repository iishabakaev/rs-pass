import { afterEach, expect, it, vi } from "vitest";
import { BridgeError } from "@/lib/bridge/native-client";
import type { LoginCheck } from "@/lib/bridge/protocol";
import { PagePrompt } from "@/lib/prompt";
import { handleSaveMessage } from "./background-save";
import { startSaveLogin } from "./content-save";
import { PENDING_MS, PendingSaves } from "./pending";
import { LATER, OPEN_APP, RECHECK, SAVE, SAVE_NEW, SAVE_TAG } from "./prompt-view";

const runtime = vi.hoisted(() => ({
  id: "ext",
  sendMessage: vi.fn(),
  onMessage: { addListener: vi.fn() },
}));
vi.mock("wxt/browser", () => ({ browser: { runtime } }));

const url = "https://shop.test/login";
const credentials = { username: "ann", password: "fixture" };
const work = { id: "w", name: "Work", personal: false };
const save: LoginCheck = { action: "save", item_id: null, title: null, vaults: [work] };
const found: LoginCheck = {
  action: "add_site",
  item_id: "existing",
  title: "Shop",
  vaults: [{ id: "p", name: "Personal", personal: true }, work],
};

afterEach(() => {
  vi.useRealTimers();
  vi.resetAllMocks();
  document.querySelector(SAVE_TAG)?.remove();
});

function setup(initial = save) {
  vi.useFakeTimers();
  const request = vi.fn(async (method: string, _params: unknown) =>
    method === "login_check" ? initial : { id: "new" },
  );
  const openApp = vi.fn(async () => {});
  const notify = vi.fn(() =>
    runtime.onMessage.addListener.mock.calls.at(-1)?.[0](
      { type: "save-prompt-ready" },
      { id: runtime.id },
    ),
  );
  const pending = new PendingSaves({
    client: { request } as never,
    notify,
    openApp,
    isNever: async () => false,
    addNever: async () => {},
  });
  const sender = { id: runtime.id, tab: { id: 1, url }, frameId: 0, url };
  const ids = { extensionId: runtime.id, origin: "chrome-extension://ext/" };
  runtime.sendMessage.mockImplementation((msg) => handleSaveMessage(msg, sender, ids, pending));
  const prompt = new PagePrompt(document, SAVE_TAG, () => true);
  startSaveLogin(document, prompt);
  const flush = () => vi.advanceTimersByTimeAsync(0);
  const submit = async (username = credentials.username) => {
    await runtime.sendMessage({ type: "login-submitted", ...credentials, username });
    await flush();
  };
  const button = (key: string) => prompt.buttons.find((b) => b.dataset.key === key);
  const click = async (key: string) => {
    const target = button(key);
    if (!target) throw new Error(`Missing button ${key}`);
    target.click();
    await flush();
  };
  const writes = () => request.mock.calls.filter(([method]) => method === "login_save");
  return { request, pending, notify, prompt, button, click, submit, openApp, writes, flush };
}

it("recovers a locked write on an eventless desktop and requires fresh consent", async () => {
  const s = setup();
  await s.submit();
  s.request.mockRejectedValueOnce(new BridgeError("locked"));
  await s.click(SAVE);
  await s.click(OPEN_APP);
  expect(s.openApp).toHaveBeenCalledOnce();
  await s.click(RECHECK);
  expect(s.request).toHaveBeenLastCalledWith("login_check", { ...credentials, url });
  expect(s.writes()).toHaveLength(1);
  await s.click(SAVE);
  expect(s.writes()).toEqual(Array(2).fill(["login_save", { ...credentials, url, vault: "w" }]));
  expect(s.pending.info(1)).toBeNull();
});

it("dismisses a known pair on external unlock without writing", async () => {
  const s = setup();
  s.request.mockRejectedValueOnce(new BridgeError("locked"));
  await s.submit();
  expect(s.button(OPEN_APP)).toBeDefined();
  s.notify.mockClear();
  s.request.mockResolvedValueOnce({ ...save, action: "none" });
  await s.pending.unlocked();
  await s.flush();
  expect(s.notify).toHaveBeenCalledWith(1);
  expect(s.pending.info(1)).toBeNull();
  expect(s.prompt.buttons).toHaveLength(0);
  expect(s.writes()).toHaveLength(0);
});

it("ignores an eventless recheck that finishes after replacement", async () => {
  const s = setup();
  s.request.mockRejectedValueOnce(new BridgeError("locked"));
  await s.submit();
  await s.click(OPEN_APP);
  let finish = () => {};
  s.request.mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        finish = () => resolve(found);
      }),
  );
  await s.click(RECHECK);
  await s.submit("bob");
  finish();
  await s.flush();
  expect(s.pending.info(1)).toMatchObject({ username: "bob", action: "save" });
  await s.click(LATER);
  await s.pending.unlocked();
  expect(s.pending.info(1)).toBeNull();
  expect(s.writes()).toHaveLength(0);
});

it("preserves the original deadline across lock, retry and unlock", async () => {
  const s = setup();
  await s.submit();
  await vi.advanceTimersByTimeAsync(PENDING_MS - 1);
  s.pending.locked();
  await s.flush();
  s.request.mockRejectedValueOnce(new BridgeError("locked"));
  await s.click(RECHECK);
  expect(s.button(OPEN_APP)).toBeDefined();
  await vi.advanceTimersByTimeAsync(1);
  await s.pending.unlocked();
  expect(s.prompt.buttons).toHaveLength(0);
  expect(s.pending.info(1)).toBeNull();
  expect(s.writes()).toHaveLength(0);
});

it.each(["timeout", "desktop_not_running", "internal"] as const)(
  "shows %s without replay",
  async (code) => {
    const s = setup();
    await s.submit();
    s.request.mockRejectedValueOnce(new BridgeError(code));
    await s.click(SAVE);
    expect(s.button(LATER)?.textContent).toBe("Close");
    await s.click(LATER);
    await s.pending.unlocked();
    expect(s.pending.info(1)).toBeNull();
    expect(s.writes()).toHaveLength(1);
  },
);

it("lets the user cancel or choose Work when saving a separate login", async () => {
  const s = setup(found);
  await s.submit();
  await s.click(SAVE_NEW);
  expect(s.button("vault:p")).toBeDefined();
  await s.click(LATER);
  expect(s.writes()).toHaveLength(0);
  await s.submit();
  await s.click(SAVE_NEW);
  await s.click("vault:w");
  expect(s.writes()).toEqual([["login_save", { ...credentials, url, vault: "w", save_new: true }]]);
});

it("saves a separate login directly to the sole writable vault", async () => {
  const s = setup({ ...found, vaults: [work] });
  await s.submit();
  expect(s.button(SAVE_NEW)?.textContent).toContain("Work");
  await s.click(SAVE_NEW);
  expect(s.writes()).toEqual([["login_save", { ...credentials, url, vault: "w", save_new: true }]]);
});

it.each(["expiry", "replacement"])("ignores a locked write reply after %s", async (reason) => {
  const s = setup();
  await s.submit();
  let finish = () => {};
  s.request.mockImplementationOnce(
    () =>
      new Promise((_, reject) => {
        finish = () => reject(new BridgeError("locked"));
      }),
  );
  await s.click(SAVE);
  if (reason === "expiry") await vi.advanceTimersByTimeAsync(PENDING_MS);
  const replacement = reason === "replacement" ? s.submit("bob") : undefined;
  finish();
  await replacement;
  await s.flush();
  await s.pending.unlocked();
  expect(s.pending.info(1)?.username).toBe(reason === "replacement" ? "bob" : undefined);
  if (reason === "expiry") expect(s.button(LATER)).toBeUndefined();
  expect(s.button(OPEN_APP)).toBeUndefined();
  expect(s.writes()).toHaveLength(1);
});

it.each(["error", "success", "replacement", "expiry"])(
  "reports a delayed save on the landing document once: %s",
  async (outcome) => {
    const s = setup();
    await s.submit();
    const result = Promise.withResolvers<{ id: string }>();
    s.request.mockReturnValueOnce(result.promise);
    s.notify();
    s.notify();
    await s.flush();
    await s.click(SAVE);
    document.querySelector(SAVE_TAG)?.remove();
    const next = new PagePrompt(document, SAVE_TAG, () => true);
    startSaveLogin(document, next);
    await s.flush();
    const replacement = outcome === "replacement" ? s.submit("bob") : undefined;
    if (outcome === "expiry") await vi.advanceTimersByTimeAsync(PENDING_MS);
    if (outcome === "success") result.resolve({ id: "ok" });
    else result.reject(new BridgeError("timeout"));
    await replacement;
    await s.flush();
    const close = () => next.buttons.find((b) => b.textContent === "Close");
    expect(!!close()).toBe(outcome === "error");
    expect(JSON.stringify(s.pending.info(1))).not.toContain(credentials.password);
    close()?.click();
    await s.flush();
    s.notify();
    await s.flush();
    expect(close()).toBeUndefined();
    expect(s.writes()).toHaveLength(1);
  },
);

it("keeps a single warning when two ready messages repeat in one document", async () => {
  const s = setup();
  await s.submit();
  s.notify();
  s.notify();
  await s.flush();
  s.request.mockRejectedValueOnce(new BridgeError("internal"));
  await s.click(SAVE);
  expect(s.button(LATER)?.textContent).toBe("Close");
  expect(s.writes()).toHaveLength(1);
});

it("names the sole visible shared destination before Save", async () => {
  const s = setup();
  await s.submit();
  expect(s.button(SAVE)?.textContent).toBe("Save to Work");
  await s.click(SAVE);
  expect(s.writes()).toEqual([["login_save", { ...credentials, url, vault: "w" }]]);
});
