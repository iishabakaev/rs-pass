import { beforeEach, describe, expect, it, vi } from "vitest";
import { ConditionalPasskeys } from "@/features/passkey/conditional";
import type { DesktopEventMessage, FillField, TabFillMessage } from "@/lib/bridge/internal";
import type { Suggestion } from "@/lib/bridge/protocol";
import type { MenuEntry } from "@/lib/inline-menu/inline-menu";
import { fillFromBackground, probeFill } from "./background-fill";
import { startAutofill } from "./content-autofill";

const fake = vi.hoisted(() => ({
  iosSafari: false,
  call: vi.fn(),
  listener: undefined as undefined | ((msg: unknown, sender: unknown) => void),
  entries: [] as MenuEntry[],
  choose: undefined as undefined | ((entry: MenuEntry) => void),
}));

vi.mock("@/lib/ios-safari", () => ({
  get IOS_SAFARI() {
    return fake.iosSafari;
  },
}));
vi.mock("@/lib/bridge/call", () => ({ callBridge: fake.call }));
vi.mock("wxt/browser", () => ({
  browser: {
    runtime: {
      id: "extension",
      onMessage: { addListener: (listener: typeof fake.listener) => (fake.listener = listener) },
    },
  },
}));
vi.mock("@/lib/inline-menu/inline-menu", () => ({
  InlineMenu: class {
    anchor: HTMLInputElement | null = null;
    show(anchor: HTMLInputElement, entries: MenuEntry[], choose: typeof fake.choose) {
      this.anchor = anchor;
      fake.entries = entries;
      fake.choose = choose;
    }
    close() {
      this.anchor = null;
      fake.entries = [];
    }
  },
}));

const login: Suggestion = {
  id: "bank",
  title: "Bank",
  username: "alice",
  kind: "login",
  match: "host",
  has_password: false,
  has_totp: false,
};
const emit = (event: DesktopEventMessage["event"]) =>
  fake.listener?.({ type: "desktop-event", event }, { id: "extension" });

function setup(conditional?: ConditionalPasskeys) {
  const doc = document.implementation.createHTMLDocument();
  Object.defineProperties(doc, { defaultView: { value: window }, hidden: { value: false } });
  doc.body.innerHTML = '<form><input autocomplete="username"><input type="password"></form>';
  vi.spyOn(doc, "hasFocus").mockReturnValue(true);
  const input = doc.querySelector("input") as HTMLInputElement;
  if (conditional) input.autocomplete = "username webauthn";
  vi.spyOn(doc, "activeElement", "get").mockReturnValue(input);
  startAutofill(doc, vi.fn(), conditional);
  return doc;
}

function firstEntry(): MenuEntry {
  const entry = fake.entries[0];
  if (!entry) throw new Error("Expected an inline suggestion");
  return entry;
}

beforeEach(() => {
  fake.iosSafari = false;
  fake.call.mockReset();
  fake.entries = [];
  fake.choose = undefined;
});

it("iOS Safari authenticates only after selection and drops a fill when the form changes", async () => {
  fake.iosSafari = true;
  fake.call.mockResolvedValueOnce({ ok: false, error: "locked" });
  const doc = setup();
  await vi.waitFor(() => expect(firstEntry().key).toBe("rs-pass:unlock"));
  expect(fake.call.mock.calls).toEqual([["suggest"]]);

  fake.call.mockResolvedValueOnce({ ok: true, result: { unlocked: true, items: [login] } });
  fake.choose?.(firstEntry());
  await vi.waitFor(() => expect(firstEntry().key).toBe(login.id));
  expect(fake.call).toHaveBeenLastCalledWith("suggest", { authenticate: true });

  const fill = Promise.withResolvers<unknown>();
  fake.call.mockReturnValueOnce(fill.promise);
  fake.choose?.(firstEntry());
  expect(fake.call).toHaveBeenLastCalledWith(
    "fill",
    expect.objectContaining({ id: login.id, ticket: expect.any(String) }),
  );
  const old = doc.querySelector('input[type="password"]');
  old?.replaceWith(old.cloneNode());
  const msg = fake.call.mock.calls.at(-1)?.[1];
  expect(
    fillFromBackground(doc, {
      ...msg,
      type: "fill",
      url: location.href,
      credentials: { username: "alice", password: "fixture", totp: null },
    }).filled,
  ).toBe(false);
  fill.resolve({ ok: true, result: { filled: false } });
  await fill.promise;
  expect(doc.querySelector<HTMLInputElement>('input[type="password"]')?.value).toBe("");
});

describe("locked inline suggestions", () => {
  it("shows locked login metadata and opens desktop, then fills only a fresh unlocked row", async () => {
    fake.call.mockResolvedValue({ ok: true, result: { unlocked: false, items: [login] } });
    const doc = setup();
    await vi.waitFor(() => expect(fake.entries).toHaveLength(1));
    expect(fake.entries[0]).toMatchObject({
      title: "Bank",
      subtitle: "alice · Unlock to fill",
      requiresUnlock: true,
    });
    fake.choose?.(firstEntry());
    expect(fake.call).toHaveBeenLastCalledWith("open_app");
    expect(fake.call.mock.calls.some(([method]) => method === "fill")).toBe(false);

    fake.call.mockResolvedValueOnce({
      ok: true,
      result: { unlocked: true, items: [{ ...login, has_password: true }] },
    });
    emit("unlocked");
    await vi.waitFor(() => expect(firstEntry().requiresUnlock).toBeUndefined());
    fake.call.mockImplementationOnce(async (_method, params) => ({
      ok: true,
      result: fillFromBackground(doc, {
        ...params,
        type: "fill",
        url: location.href,
        credentials: { username: "alice", password: "secret", totp: null },
      }),
    }));
    fake.choose?.(firstEntry());
    await vi.waitFor(() =>
      expect(doc.querySelector<HTMLInputElement>('input[type="password"]')?.value).toBe("secret"),
    );
  });

  it.each(["locked", "unlocked", "not_paired"] as const)(
    "discards pending suggestions and old actions after %s",
    async (event) => {
      fake.call.mockResolvedValueOnce({
        ok: true,
        result: { unlocked: true, items: [{ ...login, has_password: true }] },
      });
      const doc = setup();
      await vi.waitFor(() => expect(fake.entries).toHaveLength(1));
      const oldChoice = fake.choose;
      const oldEntry = firstEntry();
      const pending = Promise.withResolvers<unknown>();
      fake.call.mockReturnValueOnce(pending.promise);
      const focused = doc.querySelector("input") as HTMLInputElement;
      focused.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
      fake.call.mockResolvedValue({ ok: true, result: { unlocked: false, items: [] } });
      emit(event);
      oldChoice?.(oldEntry);
      pending.resolve({ ok: true, result: { unlocked: true, items: [login] } });
      await pending.promise;
      await Promise.resolve();
      expect(fake.entries.some((entry) => entry.key === login.id)).toBe(false);
      expect(fake.call.mock.calls.some(([method]) => method === "fill")).toBe(false);
    },
  );
});

it("offers conditional passkeys beside passwords and signs only a chosen account for the current request", async () => {
  const passkey = {
    id: "item",
    credential_id: "AQ",
    user_name: "alice",
    user_display_name: "Alice",
  };
  const assertion = { id: "AQ", response: { signature: "fixture" } };
  fake.call.mockImplementation(async (method: string) => {
    if (method === "suggest") return { ok: true, result: { unlocked: true, items: [login] } };
    if (method === "passkey_list")
      return {
        ok: true,
        result: { items: [passkey, { ...passkey, credential_id: "Ag", user_name: "other" }] },
      };
    if (method === "passkey_get") return { ok: true, result: { credential: assertion } };
    throw new Error("unexpected bridge request");
  });
  const conditional = new ConditionalPasskeys("bank.test", fake.call);
  setup(conditional);
  const old = conditional.begin({ challenge: "AA", rpId: "bank.test" });
  await vi.waitFor(() =>
    expect(fake.entries.map((e) => e.title)).toEqual(["Sign in with a passkey", "Bank"]),
  );
  const stale = fake.choose;
  const staleEntry = firstEntry();
  const options = { challenge: "AQ", allowCredentials: [{ type: "public-key", id: "AQ" }] };
  const active = conditional.begin(options);
  expect(await old).toEqual({ kind: "fallback" });
  stale?.(staleEntry);
  expect(fake.call.mock.calls.some(([op]) => op === "passkey_list")).toBe(false);
  await vi.waitFor(() => expect(firstEntry().key).not.toBe(staleEntry.key));
  fake.choose?.(firstEntry());
  await vi.waitFor(() => expect(fake.entries.map((e) => e.title)).toEqual(["alice", "Bank"]));
  expect(fake.call.mock.calls.some(([op]) => op === "passkey_get")).toBe(false);
  fake.choose?.(firstEntry());
  expect(await active).toEqual({ kind: "credential", credential: assertion });
  expect(fake.call).toHaveBeenCalledWith("passkey_get", { options, credential_id: "AQ" });
});

it.each(["username", "password", "totp"] as const)(
  "keeps a forced %s choice on the focused field for one and two matches",
  async (role) => {
    const { runFill } = await import("@/features/commands/fill-command");
    const { handleInternal } = await import("@/features/background/router");
    const credentials = { username: "alice", password: "fixture", totp: "123456" };
    for (const count of [1, 2]) {
      const items = Array.from({ length: count }, (_, i) => ({
        ...login,
        id: String(i),
        has_totp: true,
        has_password: true,
      }));
      const result = { unlocked: true, items };
      fake.call.mockResolvedValue({ ok: true, result });
      const doc = setup();
      const [username, password] = Array.from(doc.querySelectorAll("input"));
      const code = doc.createElement("input");
      code.autocomplete = "one-time-code";
      username?.form?.append(code);
      const fields = { username, password, totp: code };
      vi.spyOn(doc, "activeElement", "get").mockReturnValue(fields[role] ?? null);
      const tab = { id: 3, frameId: 0, url: location.href };
      const request = vi.fn(async (method: string) =>
        method === "suggest" ? result : credentials,
      );
      const deliverFill = vi.fn(
        async (
          target: { item?: string; ticket?: string },
          part: TabFillMessage["credentials"],
          field?: FillField,
        ) =>
          fillFromBackground(doc, {
            type: "fill",
            url: tab.url,
            id: target.item,
            ticket: target.ticket,
            role: field,
            credentials: part,
          }),
      );
      const open = fake.listener as (
        msg: unknown,
        sender: unknown,
        resolve: (reply: unknown) => void,
      ) => void;
      const deps = {
        extensionId: "extension",
        origin: "chrome-extension://extension/",
        client: { request } as never,
        sendToTab: async (_id: number, msg: unknown) =>
          new Promise((resolve) => open(msg, { id: "extension" }, resolve)),
        setPaired: async () => {},
        activeTab: async () => tab,
        locate: async () => [tab],
        deliverFill,
        probe: async (_target: unknown, msg: Parameters<typeof probeFill>[1]) =>
          probeFill(doc, msg),
        copyTotpEnabled: async () => true,
      };
      fake.call.mockImplementation((method, params) =>
        handleInternal(
          { type: "bridge", method, params },
          { id: "extension", tab, frameId: 0, url: tab.url },
          deps,
        ),
      );
      await runFill(deps, tab, role);
      if (count === 2) {
        expect(fake.entries).toHaveLength(2);
        fake.choose?.(firstEntry());
      }
      await vi.waitFor(() => expect(fields[role]?.value).toBe(credentials[role]));
      for (const [name, input] of Object.entries(fields)) {
        if (name !== role) expect(input?.value).toBe("");
      }
      expect(deliverFill).toHaveBeenCalledOnce();
      expect(request.mock.calls.some(([op]) => op === "copy")).toBe(false);
    }
  },
);
