import { describe, expect, it, vi } from "vitest";
import type { InternalResponse } from "@/lib/bridge/internal";
import type { Suggestion } from "@/lib/bridge/protocol";
import { CANCEL, type PromptView } from "@/lib/prompt";
import { allowedAccounts, type FlowDeps, pickLogin, rpIdFor, runPasskeyRequest } from "./flow";

const credential = { id: "Y3JlZA", response: {} };
const accounts = [
  { id: "i1", credential_id: "Y3JlZA", user_name: "alice", user_display_name: "Alice" },
  { id: "i2", credential_id: "b3RoZXI", user_name: "bob", user_display_name: null },
];
const login = (id: string, username: string | null): Suggestion => ({
  id,
  title: `Bank ${id}`,
  username,
  kind: "login",
  has_password: true,
  has_totp: false,
  match: "host",
});

type Answers = Record<string, InternalResponse | undefined>;

/** Bridge answering per method; prompt answering with `pick(view)`. */
function setup(answers: Answers, pick: (v: PromptView) => string) {
  const call = vi.fn(
    async (method: string) => answers[method] ?? ({ ok: true, result: null } as InternalResponse),
  );
  const views: PromptView[] = [];
  let unlock: () => void = () => {};
  const deps: FlowDeps = {
    call: call as unknown as FlowDeps["call"],
    prompt: {
      ask: async (v) => {
        views.push(v);
        return pick(v);
      },
      close: () => {},
    },
    host: "www.bank.test",
    waitUnlocked: () =>
      new Promise((r) => {
        unlock = r;
      }),
  };
  return { deps, call, views, unlock: () => unlock() };
}

const keyOf = (label: string) => (v: PromptView) =>
  [...(v.accounts ?? []), ...v.actions].find((c) => c.label === label)?.key ?? CANCEL;

const getOpts = { challenge: "AQ", rpId: "bank.test" };
const createOpts = { challenge: "AQ", rp: { name: "Bank" }, user: { id: "AQ", name: "alice" } };

describe("get", () => {
  it("signs in with the chosen account", async () => {
    const { deps, call, views } = setup(
      {
        passkey_list: { ok: true, result: { items: accounts } },
        passkey_get: { ok: true, result: { credential } },
      },
      keyOf("bob"),
    );
    const outcome = await runPasskeyRequest(deps, "get", getOpts);
    expect(views[0]?.title).toBe("Sign in to bank.test with rs-pass");
    expect(call).toHaveBeenCalledWith("passkey_list", { rp_id: "bank.test" });
    expect(call).toHaveBeenCalledWith("passkey_get", {
      options: getOpts,
      credential_id: "b3RoZXI",
    });
    expect(outcome).toEqual({ kind: "credential", credential });
  });

  it("'Use another device' hands over to the browser", async () => {
    const { deps, call } = setup(
      { passkey_list: { ok: true, result: { items: accounts } } },
      keyOf("Use another device"),
    );
    expect(await runPasskeyRequest(deps, "get", getOpts)).toEqual({ kind: "fallback" });
    expect(call).not.toHaveBeenCalledWith("passkey_get", expect.anything());
  });

  it("falls back without a prompt when nothing matches or rs-pass is unavailable", async () => {
    const allow = { ...getOpts, allowCredentials: [{ type: "public-key", id: "eHl6" }] };
    const none = setup({ passkey_list: { ok: true, result: { items: accounts } } }, keyOf("x"));
    expect(await runPasskeyRequest(none.deps, "get", allow)).toEqual({ kind: "fallback" });
    const down = setup({ passkey_list: { ok: false, error: "desktop_not_running" } }, keyOf("x"));
    expect(await runPasskeyRequest(down.deps, "get", getOpts)).toEqual({ kind: "fallback" });
    expect(none.views).toEqual([]);
    expect(down.views).toEqual([]);
  });

  it("closing the prompt is NotAllowedError", async () => {
    const { deps } = setup(
      { passkey_list: { ok: true, result: { items: accounts } } },
      () => CANCEL,
    );
    expect(await runPasskeyRequest(deps, "get", getOpts)).toEqual({
      kind: "error",
      name: "NotAllowedError",
    });
  });

  it("locked: opens rs-pass and retries on unlock", async () => {
    const answers: Answers = {
      passkey_list: { ok: false, error: "locked" },
      passkey_get: { ok: true, result: { credential } },
    };
    const s = setup(answers, (v) =>
      v.title.startsWith("Unlock") ? keyOf("Unlock in rs-pass")(v) : keyOf("alice")(v),
    );
    const ask = s.deps.prompt.ask;
    // The "waiting" view stays open until the desktop reports `unlocked`.
    s.deps.prompt.ask = (v) => (v.title.startsWith("Waiting") ? new Promise(() => {}) : ask(v));
    const run = runPasskeyRequest(s.deps, "get", getOpts);
    await vi.waitFor(() => expect(s.call).toHaveBeenCalledWith("open_app"));
    answers.passkey_list = { ok: true, result: { items: accounts } };
    s.unlock();
    expect(await run).toEqual({ kind: "credential", credential });
    expect(s.call).toHaveBeenCalledWith("passkey_get", {
      options: getOpts,
      credential_id: "Y3JlZA",
    });
  });
});

describe("create", () => {
  const suggest = (items: Suggestion[]) =>
    ({ ok: true, result: { unlocked: true, items } }) as const;

  it("saves into the login with the same username", async () => {
    const { deps, call, views } = setup(
      {
        suggest: suggest([login("a", "bob"), login("b", "alice")]),
        passkey_create: { ok: true, result: { credential } },
      },
      keyOf("Save"),
    );
    const outcome = await runPasskeyRequest(deps, "create", createOpts);
    expect(views[0]?.title).toBe("Save passkey for www.bank.test in rs-pass?");
    expect(views[0]?.note).toBe("alice · Adds it to the login “Bank b”.");
    expect(call).toHaveBeenCalledWith("passkey_create", { options: createOpts, item_id: "b" });
    expect(outcome).toEqual({ kind: "credential", credential });
  });

  it("'Save as new login' omits item_id; passkey_exists is InvalidStateError", async () => {
    const { deps, call } = setup(
      {
        suggest: suggest([login("a", "alice")]),
        passkey_create: { ok: false, error: "passkey_exists" },
      },
      keyOf("Save as new login"),
    );
    expect(await runPasskeyRequest(deps, "create", createOpts)).toEqual({
      kind: "error",
      name: "InvalidStateError",
    });
    expect(call).toHaveBeenCalledWith("passkey_create", { options: createOpts });
  });

  it("shows a failed save instead of handing it to the browser", async () => {
    const answers = { suggest: suggest([]), passkey_create: { ok: false, error: "internal" } };
    const failed = (v: PromptView) => (v.title.startsWith("rs-pass could not") ? "close" : "save");
    const closed = setup(answers as Answers, failed);
    expect(await runPasskeyRequest(closed.deps, "create", createOpts)).toEqual({
      kind: "error",
      name: "NotAllowedError",
    });
    expect(closed.views[1]?.title).toBe("rs-pass could not save the passkey for www.bank.test");
    expect(closed.views[1]?.note).toBe(
      "Error: EXT-PASSKEYCREATE-APP. Details are in extension diagnostics.",
    );
    const other = setup(answers as Answers, (v) =>
      v.title.startsWith("rs-pass could not") ? keyOf("Use another device")(v) : "save",
    );
    expect(await runPasskeyRequest(other.deps, "create", createOpts)).toEqual({ kind: "fallback" });
  });

  it("falls back for an RP ID the page may not use", async () => {
    const { deps, call } = setup({}, keyOf("Save"));
    const foreign = { ...createOpts, rp: { id: "evil.test", name: "x" } };
    expect(await runPasskeyRequest(deps, "create", foreign)).toEqual({ kind: "fallback" });
    expect(call).not.toHaveBeenCalled();
  });
});

describe("helpers", () => {
  it("rpIdFor accepts the host and its parents only", () => {
    expect(rpIdFor("get", {}, "a.bank.test")).toBe("a.bank.test");
    expect(rpIdFor("get", { rpId: "Bank.test" }, "a.bank.test")).toBe("bank.test");
    expect(rpIdFor("get", { rpId: "nk.test" }, "a.bank.test")).toBeNull();
    expect(rpIdFor("create", { rp: { id: "" } }, "bank.test")).toBeNull();
  });

  it("pickLogin takes the same user's login, else one without a username, never another user's", () => {
    const items = [login("a", "bob"), login("b", "Alice "), login("c", null)];
    expect(pickLogin(items, "alice")?.id).toBe("b");
    expect(pickLogin(items, "carol")?.id).toBe("c");
    expect(pickLogin(items.slice(0, 2), "carol")).toBeNull();
    expect(pickLogin([{ ...login("d", null), match: null }], null)).toBeNull();
  });

  it("allowedAccounts filters by credential id, padding-insensitive", () => {
    expect(allowedAccounts(accounts, undefined)).toEqual(accounts);
    expect(allowedAccounts(accounts, [{ id: "Y3JlZA==" }])).toEqual([accounts[0]]);
  });
});
