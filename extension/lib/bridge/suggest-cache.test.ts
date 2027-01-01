import { describe, expect, it, vi } from "vitest";
import { BridgeError } from "./native-client";
import { SUGGEST_TTL_MS, SuggestCache } from "./suggest-cache";
import { fillTab } from "./tab-fill";

function setUp() {
  let now = 0;
  const request = vi.fn(async (method: string, _params: unknown) => {
    if (method === "fill") return { username: "u", password: "p", totp: null };
    return { unlocked: true, items: [] };
  });
  const cache = new SuggestCache({ request } as never, () => now);
  const suggests = () => request.mock.calls.filter(([m]) => m === "suggest").length;
  const tick = (ms: number) => {
    now += ms;
  };
  return { cache, request, suggests, tick };
}

const suggest = (cache: SuggestCache, url = "https://bank.test/login") =>
  cache.request("suggest", { url });

describe("SuggestCache", () => {
  it("asks the desktop once per page while within the TTL", async () => {
    const { cache, suggests, tick } = setUp();
    await Promise.all([suggest(cache), suggest(cache)]);
    await suggest(cache, "https://bank.test/login#step2");
    tick(SUGGEST_TTL_MS - 1);
    await suggest(cache);
    expect(suggests()).toBe(1);
    tick(1);
    await suggest(cache);
    expect(suggests()).toBe(2);
  });

  it("keys by path: URL rules can match one page and not another", async () => {
    const { cache, suggests } = setUp();
    await suggest(cache, "https://bank.test/exact/page");
    await suggest(cache, "https://bank.test/exact/page2");
    expect(suggests()).toBe(2);
  });

  it("drops results after fill, login_save, and on clear (lock / unlock)", async () => {
    const { cache, suggests } = setUp();
    await suggest(cache);
    await cache.request("fill", { id: "a", url: "https://bank.test/login" });
    await suggest(cache);
    expect(suggests()).toBe(2);
    await cache.request("login_save", { username: "u", password: "p", url: "https://x.test/" });
    await suggest(cache);
    expect(suggests()).toBe(3);
    cache.clear();
    await suggest(cache);
    expect(suggests()).toBe(4);
    await cache.request("search", { query: "x" });
    await suggest(cache);
    expect(suggests()).toBe(4);
  });

  it("does not keep errors", async () => {
    const { cache, request, suggests } = setUp();
    request.mockRejectedValueOnce(new BridgeError("locked"));
    await expect(suggest(cache)).rejects.toThrow();
    await suggest(cache);
    expect(suggests()).toBe(2);
  });

  it.each([
    ["consume_hotp", false],
    ["consume_hotp", true],
    ["consume_custom_hotp", false],
    ["consume_custom_hotp", true],
  ] as const)(
    "refreshes HOTP capability metadata after %s delivery (failure=%s)",
    async (method, failed) => {
      const { cache, request, suggests } = setUp();
      await suggest(cache);
      const pending = Promise.withResolvers<never>();
      request.mockReturnValueOnce(pending.promise);
      const params =
        method === "consume_hotp" ? { id: "bank" } : { id: "bank", source: { label: "OTP" } };
      const consume = cache.request(method, params);
      const outcome = failed
        ? expect(consume).rejects.toMatchObject({ code: "timeout" })
        : expect(consume).resolves.toBeNull();
      await suggest(cache);
      expect(suggests()).toBe(2);
      if (failed) pending.reject(new BridgeError("timeout"));
      else pending.resolve(null as never);
      await outcome;
      await suggest(cache);
      expect(suggests()).toBe(3);
      expect(request.mock.calls.filter(([called]) => called === method)).toHaveLength(1);
    },
  );

  it("keeps concurrent unpaired status replies available to the pairing screen", async () => {
    const { cache, request } = setUp();
    const status = { version: 2, paired: false, unlocked: false };
    request.mockResolvedValue(status as never);
    await expect(
      Promise.all([cache.request("status", {}), cache.request("status", {})]),
    ).resolves.toEqual([status, status]);
  });

  it("rejects stale status that would restore paired access after revocation", async () => {
    const { cache, request } = setUp();
    const pending = Promise.withResolvers<unknown>();
    request.mockReturnValueOnce(pending.promise as never);
    const status = cache.request("status", {});
    const rejected = expect(status).rejects.toMatchObject({ code: "not_paired" });
    cache.clear("not_paired");
    pending.resolve({ version: 2, paired: true, unlocked: true });
    await rejected;
  });

  it.each(["locked", "not_paired"] as const)(
    "rejects an in-flight unlocked result invalidated by %s",
    async (reason) => {
      const { cache, request } = setUp();
      const pending = Promise.withResolvers<{ unlocked: boolean; items: [] }>();
      request.mockReturnValueOnce(pending.promise);
      const old = suggest(cache);
      const rejected = expect(old).rejects.toMatchObject({ code: reason });
      cache.clear(reason);
      pending.resolve({ unlocked: true, items: [] });
      await rejected;
      await suggest(cache);
      expect(request).toHaveBeenCalledTimes(2);
    },
  );

  it("drops cached metadata on revocation reported by another method", async () => {
    const { cache, request, suggests } = setUp();
    await suggest(cache);
    request.mockRejectedValueOnce(new BridgeError("not_paired"));
    await expect(cache.request("copy", { id: "a", field: "username" })).rejects.toThrow();
    await suggest(cache);
    expect(suggests()).toBe(2);
  });

  it("rejects a cached hit when the desktop locks before its consumer resumes", async () => {
    const { cache } = setUp();
    await suggest(cache);
    const hit = suggest(cache);
    const rejected = expect(hit).rejects.toMatchObject({ code: "locked" });
    cache.clear();
    await rejected;
  });

  it("refreshes cached capability flags when status detects a lock without an event", async () => {
    const { cache, request, suggests } = setUp();
    await suggest(cache);
    request.mockResolvedValueOnce({ paired: true, unlocked: false } as never);
    await cache.request("status", {});
    request.mockResolvedValueOnce({ unlocked: false, items: [] });
    await expect(suggest(cache)).resolves.toMatchObject({ unlocked: false });
    expect(suggests()).toBe(2);
  });

  it("rejects search metadata that crosses a desktop state transition", async () => {
    const { cache, request } = setUp();
    const pending = Promise.withResolvers<{ unlocked: boolean; items: [] }>();
    request.mockReturnValueOnce(pending.promise);
    const old = cache.request("search", { query: "bank" });
    const rejected = expect(old).rejects.toMatchObject({ code: "locked" });
    cache.clear();
    pending.resolve({ unlocked: true, items: [] });
    await rejected;
  });

  it.each(["locked", "unlocked", "not_paired"] as const)(
    "never delivers an in-flight fill to the tab after %s",
    async (event) => {
      const { cache, request } = setUp();
      const pending = Promise.withResolvers<{ username: string; password: string; totp: null }>();
      request.mockReturnValueOnce(pending.promise);
      const deliverFill = vi.fn();
      const fill = fillTab(
        {
          client: cache,
          deliverFill,
          locate: async () => [],
          activeTab: async () => ({ id: 1, url: "https://bank.test/login" }),
          probe: async () => "test",
        },
        { id: 1, frameId: 0, url: "https://bank.test/login", ticket: "test", page: "1.test" },
        "bank",
      );
      const reason = event === "not_paired" ? "not_paired" : "locked";
      await vi.waitFor(() => expect(request).toHaveBeenCalledOnce());
      const rejected = expect(fill).rejects.toMatchObject({ code: reason });
      cache.clear(reason);
      pending.resolve({ username: "alice", password: "secret", totp: null });
      await rejected;
      expect(deliverFill).not.toHaveBeenCalled();
    },
  );
});
