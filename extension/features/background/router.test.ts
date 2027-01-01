import { describe, expect, it, vi } from "vitest";
import { BridgeError } from "@/lib/bridge/native-client";
import {
  authorize,
  identifyCaller,
  MAX_OPTIONS_BYTES,
  type SenderInfo,
} from "@/lib/bridge/sender-policy";
import { DiagnosticBuffer, diagnosticText } from "@/lib/diagnostics";
import { handleInternal, type RouterDeps, type WebTab } from "./router";

const EXT = "ext-id";
const ORIGIN = "chrome-extension://ext-id/";
const popup: SenderInfo = { id: EXT, url: `${ORIGIN}popup.html` };
const content: SenderInfo = {
  id: EXT,
  url: "https://bank.test/login",
  frameId: 0,
  tab: { id: 7, url: "https://bank.test/login" },
};
const creds = { username: "u", password: "p", totp: null };

function deps(over: Partial<RouterDeps> = {}) {
  const request = vi.fn(async (method: string) => {
    if (method === "fill") return creds;
    if (method === "status") return { version: 1, paired: true, unlocked: true };
    return { items: [] };
  });
  const d = {
    client: { request },
    extensionId: EXT,
    origin: ORIGIN,
    activeTab: vi.fn(async () => ({ id: 3, url: "https://shop.test/" })),
    probe: async () => "test",
    deliverFill: vi.fn(async () => ({ filled: true, totpWanted: false })),
    locate: async (tab: WebTab) => [{ ...tab, frameId: 0 }],
    setPaired: vi.fn(async () => {}),
    ...over,
  };
  return {
    ...(d as RouterDeps),
    request,
    activeTab: d.activeTab,
    deliverFill: d.deliverFill,
    setPaired: d.setPaired,
  };
}

describe("identifyCaller", () => {
  it("accepts popup and top-frame content script", () => {
    expect(identifyCaller(popup, EXT, ORIGIN)).toEqual({ kind: "popup" });
    const popupInTab = { ...popup, frameId: 0, tab: { id: 3, url: `${ORIGIN}popup.html` } };
    expect(identifyCaller(popupInTab, EXT, ORIGIN)).toEqual({ kind: "popup" });
    expect(identifyCaller(content, EXT, ORIGIN)).toEqual({
      kind: "content",
      tabId: 7,
      url: "https://bank.test/login",
    });
  });

  it("rejects other extensions, subframes, non-web tabs and foreign pages", () => {
    expect(identifyCaller({ ...popup, id: "other" }, EXT, ORIGIN)).toBeNull();
    expect(identifyCaller({ ...content, frameId: 2 }, EXT, ORIGIN)).toBeNull();
    expect(identifyCaller({ ...content, url: "file:///x" }, EXT, ORIGIN)).toBeNull();
    expect(identifyCaller({ id: EXT, url: "https://evil.test/" }, EXT, ORIGIN)).toBeNull();
  });
});

describe("authorize", () => {
  const c = { kind: "content", tabId: 7, url: "https://bank.test/" } as const;

  it("limits content scripts to suggest, fill, open_app and passkeys", () => {
    for (const method of [
      "status",
      "pair",
      "search",
      "copy",
      "consume_hotp",
      "consume_custom_hotp",
      "sync",
    ] as const) {
      expect(authorize({ type: "bridge", method, params: { query: "x" } }, c)).toEqual({
        ok: false,
        error: "forbidden",
      });
    }
    expect(authorize({ type: "bridge", method: "open_app" }, c).ok).toBe(true);
  });

  it("lets the popup ask the desktop to sync, without params", () => {
    const popup = { kind: "popup" } as const;
    expect(authorize({ type: "bridge", method: "sync", params: { vault: "x" } }, popup)).toEqual({
      ok: true,
      call: { method: "sync", params: {}, url: null },
    });
  });

  it("forwards explicit HOTP consumption only from the popup without caller extras or retry", async () => {
    const d = deps();
    d.request.mockResolvedValueOnce(null as never);
    const message = {
      type: "bridge",
      method: "consume_hotp",
      params: { id: "bank", url: "https://private.test", counter: "9", field: "password" },
    };
    expect(await handleInternal(message, popup, d)).toEqual({ ok: true, result: null });
    expect(d.request).toHaveBeenCalledExactlyOnceWith("consume_hotp", { id: "bank" });
    expect(d.activeTab).not.toHaveBeenCalled();
    expect(await handleInternal(message, content, d)).toEqual({ ok: false, error: "forbidden" });
    expect(d.request).toHaveBeenCalledTimes(1);
    expect(await handleInternal({ ...message, params: { id: "" } }, popup, d)).toEqual({
      ok: false,
      error: "invalid_request",
    });
    d.request.mockRejectedValueOnce(new BridgeError("timeout"));
    expect(await handleInternal(message, popup, d)).toEqual({ ok: false, error: "timeout" });
    expect(d.request).toHaveBeenCalledTimes(2);
  });

  it.each([{ id: "b78b2a1f-d040-4f5e-bf96-6ab2df294ac6" }, { label: " Legacy OTP " }])(
    "forwards one exact custom HOTP selector without extras or built-in fallback: %j",
    async (source) => {
      const d = deps();
      d.request.mockResolvedValueOnce(null as never);
      const message = {
        type: "bridge",
        method: "consume_custom_hotp",
        params: {
          id: "bank",
          source: { ...source, secret: "private-seed", counter: "9" },
          url: "https://private.test",
          field: "password",
        },
      };
      expect(await handleInternal(message, popup, d)).toEqual({ ok: true, result: null });
      expect(d.request).toHaveBeenCalledExactlyOnceWith("consume_custom_hotp", {
        id: "bank",
        source,
      });
      expect(d.activeTab).not.toHaveBeenCalled();
      expect(await handleInternal(message, content, d)).toEqual({ ok: false, error: "forbidden" });
      d.request.mockRejectedValueOnce(new BridgeError("timeout"));
      expect(await handleInternal(message, popup, d)).toEqual({ ok: false, error: "timeout" });
      expect(d.request).toHaveBeenCalledTimes(2);
      expect(d.request.mock.calls.every(([method]) => method === "consume_custom_hotp")).toBe(true);
    },
  );

  it("rejects absent, ambiguous and malformed custom HOTP selectors before native delivery", async () => {
    const d = deps();
    for (const source of [
      undefined,
      null,
      [],
      "otp",
      {},
      { id: "" },
      { label: "" },
      { id: 1 },
      { label: 1 },
      { id: "uuid", label: "otp" },
      { id: "uuid", label: undefined },
    ]) {
      expect(
        await handleInternal(
          { type: "bridge", method: "consume_custom_hotp", params: { id: "bank", source } },
          popup,
          d,
        ),
      ).toEqual({ ok: false, error: "invalid_request" });
    }
    expect(d.request).not.toHaveBeenCalled();
  });

  it("lets content scripts call the passkey methods with the sender url", () => {
    const options = { challenge: "AQ", rpId: "bank.test" };
    const cases = [
      ["passkey_list", { rp_id: "bank.test" }],
      ["passkey_create", { options }],
      ["passkey_create", { options, item_id: "i" }],
      ["passkey_get", { options, credential_id: "Y3JlZA" }],
    ] as const;
    for (const [method, params] of cases) {
      const r = authorize(
        { type: "bridge", method, params: { ...params, url: "https://e.test" } },
        c,
      );
      expect(r).toEqual({ ok: true, call: { method, params, url: "sender" } });
    }
  });

  it("validates passkey params", () => {
    const options = { challenge: "AQ" };
    const bad: [string, Record<string, unknown>][] = [
      ["passkey_list", {}],
      ["passkey_list", { rp_id: "" }],
      ["passkey_create", {}],
      ["passkey_create", { options: [] }],
      ["passkey_create", { options: "{}" }],
      ["passkey_create", { options, item_id: 5 }],
      ["passkey_create", { options: { blob: "x".repeat(MAX_OPTIONS_BYTES) } }],
      ["passkey_get", { options }],
      ["passkey_get", { options, credential_id: {} }],
    ];
    for (const [method, params] of bad) {
      expect(authorize({ type: "bridge", method: method as "passkey_get", params }, c)).toEqual({
        ok: false,
        error: "invalid_request",
      });
    }
  });

  it("copies options to plain JSON", () => {
    const r = authorize(
      { type: "bridge", method: "passkey_create", params: { options: { a: 1, f: () => 1 } } },
      c,
    );
    expect(r.ok && r.call.params).toEqual({ options: { a: 1 } });
  });

  it("drops caller-supplied urls and unknown params", () => {
    const r = authorize(
      { type: "bridge", method: "fill", params: { id: "a", url: "https://evil.test", x: 1 } },
      c,
    );
    expect(r).toEqual({ ok: true, call: { method: "fill", params: { id: "a" }, url: "sender" } });
  });

  it("validates params", () => {
    const p = { kind: "popup" } as const;
    expect(authorize({ type: "bridge", method: "pair", params: { code: "12345" } }, p).ok).toBe(
      false,
    );
    expect(
      authorize({ type: "bridge", method: "copy", params: { id: "a", field: "x" } }, p).ok,
    ).toBe(false);
    expect(authorize({ type: "bridge", method: "nope" as "status" }, p)).toEqual({
      ok: false,
      error: "invalid_request",
    });
  });
});

describe("handleInternal", () => {
  it("content fill uses the sender tab url, not the page-supplied one", async () => {
    const d = deps({ activeTab: async () => content.tab });
    const msg = {
      type: "bridge",
      method: "fill",
      params: { id: "i", ticket: "test", url: "https://evil.test/" },
    };
    const res = await handleInternal(msg, content, d);
    expect(d.request).toHaveBeenCalledWith("fill", { id: "i", url: "https://bank.test/login" });
    expect(res).toEqual({ ok: true, result: { filled: true } });
    expect(d.deliverFill).toHaveBeenCalledWith(
      expect.objectContaining({ id: 7, item: "i", ticket: "test" }),
      creds,
    );
  });

  it("passkey calls carry the sender tab url, never the page's", async () => {
    const d = deps();
    const params = { options: { challenge: "AQ" }, credential_id: "Y3JlZA", url: "https://e.test" };
    await handleInternal({ type: "bridge", method: "passkey_get", params }, content, d);
    expect(d.request).toHaveBeenCalledWith("passkey_get", {
      options: { challenge: "AQ" },
      credential_id: "Y3JlZA",
      url: "https://bank.test/login",
    });
  });

  it("popup fill uses the active tab url and delivers credentials to the tab only", async () => {
    const d = deps();
    const res = await handleInternal(
      { type: "bridge", method: "fill", params: { id: "i", page: "3.test" } },
      popup,
      d,
    );
    expect(d.request).toHaveBeenCalledWith("fill", { id: "i", url: "https://shop.test/" });
    expect(d.deliverFill).toHaveBeenCalledWith(
      expect.objectContaining({ id: 3, url: "https://shop.test/", frameId: 0 }),
      creds,
    );
    expect(res).toEqual({ ok: true, result: { filled: true } });
  });

  it("popup fill without a web tab fails with no_tab", async () => {
    const buffer = new DiagnosticBuffer("1.2.3", () => 1);
    const d = deps({
      activeTab: async () => ({ id: 1, url: "chrome://newtab/" }),
      onDiagnostic: (event) => buffer.record(event),
    });
    const res = await handleInternal(
      { type: "bridge", method: "fill", params: { id: "i" } },
      popup,
      d,
    );
    expect(res).toEqual({ ok: false, error: "no_tab" });
    expect(d.request).not.toHaveBeenCalled();
    expect(diagnosticText(buffer.snapshot())).toContain("[EXT-FILL-TAB-MISSING]");
    expect(diagnosticText(buffer.snapshot())).not.toContain("chrome://");
  });

  it("records local browser failures without their exception text or duplicating native errors", async () => {
    const buffer = new DiagnosticBuffer("1.2.3", () => 1);
    const activeTab = vi.fn(async () => ({ id: 1, url: "https://bank.test" }));
    activeTab.mockRejectedValueOnce(new Error("https://private.test/private-password"));
    const d = deps({ activeTab, onDiagnostic: (event) => buffer.record(event) });
    const res = await handleInternal(
      { type: "bridge", method: "fill", params: { id: "private" } },
      popup,
      d,
    );
    expect(res).toEqual({ ok: false, error: "internal" });
    expect(diagnosticText(buffer.snapshot())).toContain("[EXT-FILL-APP]");
    expect(diagnosticText(buffer.snapshot())).not.toContain("private");
    d.request.mockRejectedValueOnce(new BridgeError("timeout"));
    await handleInternal({ type: "bridge", method: "status" }, popup, d);
    expect(buffer.snapshot().entries).toHaveLength(1);
  });

  it("tracks pairing from status and not_paired", async () => {
    const d = deps();
    await handleInternal({ type: "bridge", method: "status" }, popup, d);
    expect(d.setPaired).toHaveBeenLastCalledWith(true);
    d.request.mockRejectedValueOnce(new BridgeError("not_paired"));
    const res = await handleInternal(
      { type: "bridge", method: "search", params: { query: "a" } },
      popup,
      d,
    );
    expect(res).toEqual({ ok: false, error: "not_paired" });
    expect(d.setPaired).toHaveBeenLastCalledWith(false);
  });

  it("rejects messages from unknown senders", async () => {
    const d = deps();
    const res = await handleInternal({ type: "bridge", method: "status" }, { id: "x" }, d);
    expect(res).toEqual({ ok: false, error: "forbidden" });
  });
});
