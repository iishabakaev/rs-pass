import { afterEach, describe, expect, it, vi } from "vitest";
import { BridgeError } from "@/lib/bridge/native-client";
import type { LoginCheck } from "@/lib/bridge/protocol";
import { handleSaveMessage } from "./background-save";
import { watchSubmits } from "./capture";
import { PENDING_MS, PendingSaves } from "./pending";

const platform = vi.hoisted(() => ({ iosSafari: false }));
vi.mock("@/lib/ios-safari", () => ({
  get IOS_SAFARI() {
    return platform.iosSafari;
  },
}));
afterEach(() => {
  platform.iosSafari = false;
});

const save: LoginCheck = {
  action: "save",
  item_id: null,
  title: null,
  vaults: [
    { id: "p", name: "Personal", personal: true },
    { id: "w", name: "Work", personal: false },
  ],
};

function setup(check: () => Promise<LoginCheck>) {
  const never: string[] = [];
  let now = 0;
  const request = vi.fn(async (method: string, _params: unknown) =>
    method === "login_check" ? check() : { id: "new" },
  );
  const deps = {
    client: { request } as never,
    isNever: async (o: string) => never.includes(o),
    addNever: async (o: string) => void never.push(o),
    notify: vi.fn(),
    openApp: vi.fn(async () => {}),
    now: () => now,
  };
  return { saves: new PendingSaves(deps), deps, request, never, tick: (ms: number) => (now += ms) };
}

describe("PendingSaves", () => {
  it("saves into the chosen vault; never shows the password to the prompt", async () => {
    const { saves, deps, request } = setup(async () => save);
    await saves.submitted(7, "https://shop.test/login", "ann", "pw");
    expect(deps.notify).toHaveBeenCalledWith(7);
    expect(JSON.stringify(saves.info(7))).not.toContain("pw");
    expect(saves.info(7)?.host).toBe("shop.test");
    await saves.answer(7, saves.info(7)?.submission ?? "", "save", "w");
    expect(request).toHaveBeenLastCalledWith("login_save", {
      username: "ann",
      password: "pw",
      url: "https://shop.test/login",
      vault: "w",
    });
    expect(saves.info(7)).toBeNull();
  });

  it("stays quiet for known logins and never-listed sites, forgets after a while", async () => {
    const known = setup(async () => ({ ...save, action: "none" }));
    await known.saves.submitted(1, "https://a.test/", "u", "p");
    expect(known.saves.info(1)).toBeNull();

    const s = setup(async () => save);
    await s.saves.submitted(1, "https://a.test/", "u", "p");
    await s.saves.answer(1, s.saves.info(1)?.submission ?? "", "never");
    expect(s.never).toEqual(["https://a.test"]);
    await s.saves.submitted(1, "https://a.test/x", "u", "p2");
    expect(s.saves.info(1)).toBeNull();

    await s.saves.submitted(2, "https://b.test/", "u", "p");
    s.tick(PENDING_MS + 1);
    expect(s.saves.info(2)).toBeNull();
  });

  it("asks again after the desktop unlocks", async () => {
    let locked = true;
    const s = setup(async () => {
      if (locked) throw new BridgeError("locked");
      return {
        ...save,
        action: "update",
        item_id: "i1",
        vault_id: "p",
        revision: "v1",
        title: "Shop",
      };
    });
    await s.saves.submitted(3, "https://shop.test/", "ann", "new");
    expect(s.saves.info(3)?.action).toBe("locked");
    locked = false;
    await s.saves.unlocked();
    expect(s.saves.info(3)).toMatchObject({ action: "update", title: "Shop" });
    await s.saves.answer(3, s.saves.info(3)?.submission ?? "", "save");
    expect(s.request).toHaveBeenLastCalledWith("login_save", {
      username: "ann",
      password: "new",
      url: "https://shop.test/",
      item_id: "i1",
      vault: "p",
      revision: "v1",
    });
  });
});

describe("iOS Safari save review", () => {
  it("sends the password only after an explicit review and saves to the confirmed vault", async () => {
    platform.iosSafari = true;
    const s = setup(async () => ({ ...save, vaults: save.vaults.slice(0, 1) }));
    const url = "https://shop.test/login";
    await s.saves.submitted(7, url, "ann", "fixture");
    const submission = s.saves.info(7)?.submission ?? "";
    expect(s.saves.info(7)?.action).toBe("locked");
    expect(s.request.mock.calls).toEqual([["status", {}]]);
    await s.saves.answer(7, submission, "open-app");
    expect(s.request).toHaveBeenLastCalledWith("login_check", {
      authenticate: true,
      username: "ann",
      password: "fixture",
      url,
    });
    expect(s.saves.info(7)?.action).toBe("save");
    await s.saves.answer(7, submission, "save");
    expect(s.request).toHaveBeenLastCalledWith("login_save", {
      username: "ann",
      password: "fixture",
      url,
      vault: "p",
    });
  });

  it("binds a Safari update to the reviewed vault and revision across biometric calls", async () => {
    platform.iosSafari = true;
    const url = "https://shop.test/login";
    const update: LoginCheck = {
      action: "update",
      item_id: "work/item",
      vault_id: "work",
      revision: "one",
      title: "Shop",
      vaults: [],
    };
    const s = setup(async () => update);
    await s.saves.submitted(1, url, "ann", "fixture");
    const choose = (answer: "save" | "open-app") =>
      s.saves.answer(1, s.saves.info(1)?.submission ?? "", answer);
    await choose("open-app");
    s.request.mockRejectedValueOnce(new BridgeError("not_found"));
    await choose("save");
    expect(s.request).toHaveBeenLastCalledWith("login_save", {
      url,
      username: "ann",
      password: "fixture",
      item_id: "work/item",
      vault: "work",
      revision: "one",
    });
    expect(s.saves.info(1)?.action).toBe("locked");
    s.request.mockResolvedValueOnce({ ...update, revision: "two" });
    await choose("open-app");
    expect(s.request.mock.calls.filter(([m]) => m === "login_save")).toHaveLength(1);
    await choose("save");
    expect(s.request).toHaveBeenLastCalledWith(
      "login_save",
      expect.objectContaining({ revision: "two" }),
    );
    expect(s.saves.info(1)).toBeNull();
  });

  it.each(["locked", "reauth_required"] as const)(
    "drops a submission when review returns %s",
    async (code) => {
      platform.iosSafari = true;
      const s = setup(async () => {
        throw new BridgeError(code);
      });
      await s.saves.submitted(7, "https://shop.test/login", "ann", "fixture");
      const submission = s.saves.info(7)?.submission ?? "";
      await expect(s.saves.answer(7, submission, "open-app")).rejects.toMatchObject({ code });
      expect(s.saves.info(7)).toBeNull();
      expect(await s.saves.answer(7, submission, "save")).toBe(false);
      expect(s.request.mock.calls.map(([method]) => method)).toEqual(["status", "login_check"]);
    },
  );
});

describe("PendingSaves ordering", () => {
  it("checks a new submit only after the previous save reached the desktop", async () => {
    const order: string[] = [];
    let finishSave: () => void = () => {};
    const request = vi.fn(async (method: string) => {
      order.push(method);
      if (method === "login_save") {
        await new Promise<void>((done) => {
          finishSave = done;
        });
        order.push("saved");
        return { id: "new" };
      }
      return save;
    });
    const saves = new PendingSaves({
      client: { request } as never,
      isNever: async () => false,
      addNever: async () => {},
      notify: () => {},
      openApp: async () => {},
    });
    await saves.submitted(1, "https://shop.test/", "ann", "pw");
    const answered = saves.answer(1, saves.info(1)?.submission ?? "", "save", "p");
    const again = saves.submitted(1, "https://shop.test/", "ann", "pw");
    await Promise.resolve();
    finishSave();
    await Promise.all([answered, again]);
    expect(order).toEqual(["login_check", "login_save", "saved", "login_check"]);
  });

  it("adds the site to the login holding the typed password, or saves a new one", async () => {
    const found: LoginCheck = {
      ...save,
      action: "add_site",
      item_id: "i1",
      vault_id: "p",
      revision: "v1",
      title: "Shop",
    };
    const s = setup(async () => found);
    await s.saves.submitted(4, "https://accounts.other.test/signin", "ann", "pw");
    expect(s.saves.info(4)).toMatchObject({ action: "add_site", title: "Shop" });
    await s.saves.answer(4, s.saves.info(4)?.submission ?? "", "save");
    expect(s.request).toHaveBeenLastCalledWith("login_save", {
      username: "ann",
      password: "pw",
      url: "https://accounts.other.test/signin",
      item_id: "i1",
      vault: "p",
      revision: "v1",
      add_site: true,
    });
    await s.saves.submitted(4, "https://accounts.other.test/signin", "ann", "pw");
    await s.saves.answer(4, s.saves.info(4)?.submission ?? "", "save-new", "p");
    expect(s.request).toHaveBeenLastCalledWith("login_save", {
      username: "ann",
      password: "pw",
      url: "https://accounts.other.test/signin",
      vault: "p",
      save_new: true,
    });
  });
});

it("binds an embedded form's consent to its displayed submission and the embedding origin", async () => {
  const s = setup(async () => save);
  const top = "https://shop.test";
  const url = "https://login.test/form";
  await s.saves.submitted(17, url, "alice", "first", top);
  expect(s.saves.info(17, "https://elsewhere.test")).toBeNull();
  const shown = s.saves.info(17, top);
  expect(shown?.frame).toEqual({ origin: "https://login.test", topOrigin: top });
  await s.saves.submitted(17, url, "bob", "second", top);
  expect(await s.saves.answer(17, shown?.submission ?? "", "save", "w", top)).toBe(false);
  const current = s.saves.info(17, top)?.submission ?? "";
  expect(await s.saves.answer(17, current, "save", "w", "https://elsewhere.test")).toBe(false);
  expect(s.request.mock.calls.filter(([op]) => op === "login_save")).toHaveLength(0);
  expect(await s.saves.answer(17, current, "save", "w", top)).toBe(true);
  expect(s.request).toHaveBeenLastCalledWith("login_save", {
    username: "bob",
    password: "second",
    url,
    vault: "w",
  });
});

it("uses browser frame addresses for capture and allows only its top page to read and answer", async () => {
  const s = setup(async () => save);
  const ids = { extensionId: "ext", origin: "chrome-extension://ext/" };
  const sender = {
    id: "ext",
    frameId: 3,
    url: "https://id.test/login",
    origin: "https://id.test",
    tab: { id: 5, url: "https://shop.test/" },
  };
  const submit = {
    type: "login-submitted",
    username: "u",
    password: "p",
    url: "https://unrelated.test",
  };
  await handleSaveMessage(submit, { ...sender, origin: "null" }, ids, s.saves);
  await handleSaveMessage(submit, { ...sender, id: "other" }, ids, s.saves);
  expect(s.request).not.toHaveBeenCalled();
  await handleSaveMessage(submit, sender, ids, s.saves);
  const info = s.saves.info(5, sender.tab.url);
  expect(info?.frame).toEqual({ origin: sender.origin, topOrigin: "https://shop.test" });
  await expect(
    handleSaveMessage({ type: "save-prompt-query" }, sender, ids, s.saves),
  ).resolves.toBeNull();
  const answer = {
    type: "save-prompt-answer",
    submission: info?.submission,
    answer: "save",
    vault: "w",
  };
  await handleSaveMessage(answer, sender, ids, s.saves);
  expect(s.request).toHaveBeenCalledTimes(1);
  const top = { ...sender, frameId: 0, url: sender.tab.url, origin: "https://shop.test" };
  await handleSaveMessage(answer, top, ids, s.saves);
  expect(s.request).toHaveBeenLastCalledWith("login_save", {
    username: "u",
    password: "p",
    url: sender.url,
    vault: "w",
  });
});

it.each(["login_check", "login_save"] as const)(
  "rechecks when unlock overtakes %s, retaining the deadline",
  async (method) => {
    for (const action of ["none", "update", "expired"] as const) {
      const s = setup(async () => save);
      const started = Promise.withResolvers<void>();
      const gate = Promise.withResolvers<LoginCheck>();
      if (method === "login_save")
        await s.saves.submitted(1, "https://shop.test/", "ann", "fixture");
      s.request.mockImplementationOnce(async () => {
        started.resolve();
        return gate.promise;
      });
      const answer =
        method === "login_check"
          ? s.saves.submitted(1, "https://shop.test/", "ann", "fixture")
          : s.saves.answer(1, s.saves.info(1)?.submission ?? "", "save", "w");
      await started.promise;
      s.saves.locked();
      await s.saves.unlocked();
      if (action === "expired") s.tick(PENDING_MS);
      s.request.mockResolvedValueOnce({
        ...save,
        action: action === "update" ? "update" : "none",
        item_id: "i1",
        title: "New title",
        vaults: [],
      });
      gate.reject(new BridgeError("locked"));
      await answer;
      if (action === "update")
        expect(s.saves.info(1)).toMatchObject({ action, title: "New title" });
      else expect(s.saves.info(1)).toBeNull();
      expect(s.request.mock.calls.filter(([m]) => m === "login_save")).toHaveLength(
        method === "login_save" ? 1 : 0,
      );
      expect(s.request.mock.calls.filter(([m]) => m === "login_check")).toHaveLength(
        action === "expired" ? 1 : 2,
      );
      s.saves.forget(1);
    }
  },
);

it("requests a new decision on conflict and never replays the prior approval", async () => {
  const update: LoginCheck = {
    ...save,
    action: "update",
    item_id: "one",
    vault_id: "p",
    revision: "before",
    vaults: [],
  };
  const s = setup(async () => update);
  await s.saves.submitted(1, "https://shop.test/login", "ann", "B");
  const old = s.saves.info(1)?.submission ?? "";
  s.request
    .mockRejectedValueOnce(new BridgeError("not_found"))
    .mockResolvedValueOnce({ ...update, revision: "after" });
  await s.saves.answer(1, old, "save");
  const fresh = s.saves.info(1);
  expect(fresh?.action).toBe("update");
  expect(fresh?.submission).not.toBe(old);
  expect(await s.saves.answer(1, old, "save")).toBe(false);
  expect(s.request.mock.calls.map(([method]) => method)).toEqual([
    "login_check",
    "login_save",
    "login_check",
  ]);
  await s.saves.answer(1, fresh?.submission ?? "", "save");
  expect(s.request).toHaveBeenLastCalledWith(
    "login_save",
    expect.objectContaining({ revision: "after", vault: "p", item_id: "one" }),
  );
});

it("shows guidance instead of repeating an unsupported URL rule", async () => {
  const s = setup(async () => save);
  await s.saves.submitted(1, "https://shop.test/login", "ann", "fixture");
  s.request.mockRejectedValueOnce(new BridgeError("url_mismatch"));
  await s.saves.answer(1, s.saves.info(1)?.submission ?? "", "save", "p");
  expect(s.saves.info(1)).toMatchObject({ action: "warning", manualUrl: true, username: "" });
  expect(s.request).toHaveBeenCalledTimes(2);
  s.saves.forget(1);
});

it.each(["decline", "failure", "expiry"])(
  "accepts fresh input in the same SPA after %s",
  async (end) => {
    const s = setup(async () => save);
    document.body.innerHTML =
      '<form><input value="ann"><input type="password"><button>Sign in</button></form>';
    const form = document.querySelector("form") as HTMLFormElement;
    const field = form.querySelector('input[type="password"]') as HTMLInputElement;
    const button = form.querySelector("button") as HTMLButtonElement;
    let checking = Promise.resolve();
    const stop = watchSubmits(
      document,
      ({ username, password }) => {
        checking = s.saves.submitted(1, "https://shop.test/login", username, password);
      },
      () => true,
    );
    const attempt = async (typed: boolean) => {
      field.value = "fixture";
      if (typed) field.dispatchEvent(new Event("input", { bubbles: true }));
      button.dispatchEvent(new Event("click", { bubbles: true }));
      form.dispatchEvent(new Event("submit", { bubbles: true }));
      await checking;
    };
    const checks = () => s.request.mock.calls.filter(([m]) => m === "login_check").length;
    try {
      await attempt(true);
      expect(checks()).toBe(1);
      const first = s.saves.info(1)?.submission ?? "";
      if (end === "failure") {
        s.request.mockRejectedValueOnce(new BridgeError("internal"));
        await s.saves.answer(1, first, "save", "w");
        expect(s.saves.info(1)?.action).toBe("warning");
      } else if (end === "expiry") {
        s.tick(PENDING_MS);
        expect(s.saves.info(1)).toBeNull();
      } else await s.saves.answer(1, first, "dismiss");
      await attempt(false);
      expect(checks()).toBe(1);
      await attempt(true);
      expect(checks()).toBe(2);
      expect(s.saves.info(1)?.action).toBe("save");
      expect(s.saves.info(1)?.submission).not.toBe(first);
    } finally {
      stop();
      s.saves.forget(1);
      form.remove();
    }
  },
);
