import { describe, expect, it, vi } from "vitest";
import { BridgeError } from "@/lib/bridge/native-client";
import type { Credentials } from "@/lib/bridge/protocol";
import { memoryArea, RecentItems } from "@/lib/bridge/recent-items";
import type { SenderInfo } from "@/lib/bridge/sender-policy";
import { type FillTarget, fillTab } from "@/lib/bridge/tab-fill";
import { handleInternal, type RouterDeps } from "./router";

const EXT = "ext-id";
const ORIGIN = "chrome-extension://ext-id/";
const popup: SenderInfo = { id: EXT, url: `${ORIGIN}popup.html` };
const content: SenderInfo = {
  id: EXT,
  url: "https://id.test/password",
  frameId: 0,
  tab: { id: 7, url: "https://id.test/password" },
};
const creds: Credentials = { username: "u", password: "p", totp: "123456" };
const items = ["a", "b"].map((id) => ({ id, title: id, match: "domain" }));

const TOP: FillTarget = { id: 7, url: "https://id.test/password", frameId: 0 };

function deps(totpWanted = false, copyTotp = true, frames: FillTarget[] = [TOP]) {
  const request = vi.fn(async (method: string, params?: unknown) => {
    if (method === "fill" && (params as { url: string }).url.startsWith("https://ads.")) {
      throw new BridgeError("url_mismatch");
    }
    if (method === "fill") return creds;
    if (method === "suggest" || method === "search") return { unlocked: true, items };
    return null;
  });
  const deliverFill = vi.fn(async () => ({ filled: true, totpWanted }));
  const d: RouterDeps = {
    client: { request } as unknown as RouterDeps["client"],
    extensionId: EXT,
    origin: ORIGIN,
    activeTab: async () => ({ id: 7, url: "https://id.test/password" }),
    deliverFill,
    probe: async (target, msg) => (msg.type === "fill-page" ? "doc" : `test-${target.frameId}`),
    locate: async () => frames,
    setPaired: async () => {},
    recent: new RecentItems(memoryArea()),
    copyTotpEnabled: async () => copyTotp,
  };
  return { d, request, deliverFill };
}

const call = (method: string, params?: object) => ({
  type: "bridge",
  method,
  params: method === "fill" ? { page: "7.doc", ...params } : params,
});
const inline = (id: string) => call("fill", { id, ticket: "test-0" });

describe("recent item per tab", () => {
  it("offers the item filled on the username step first on the password step", async () => {
    const { d } = deps();
    await handleInternal(inline("b"), content, d);
    const res = await handleInternal(call("suggest"), content, d);
    expect(res).toMatchObject({ ok: true, result: { items: [{ id: "b" }, { id: "a" }] } });
  });
});

describe("one-time code to the clipboard after fill", () => {
  it("leaves HOTP passive when a login fills without a time-based code", async () => {
    const { d, request, deliverFill } = deps(true);
    request.mockImplementation(async (method) =>
      method === "fill" ? { ...creds, totp: null } : null,
    );
    await handleInternal(inline("a"), content, d);
    await handleInternal(call("fill", { id: "a" }), popup, d);
    expect(deliverFill).toHaveBeenCalledWith(expect.objectContaining(TOP), {
      ...creds,
      totp: null,
    });
    expect(request).not.toHaveBeenCalledWith("copy", expect.anything());
    expect(request).not.toHaveBeenCalledWith("consume_hotp", expect.anything());
  });
  it("copies on the desktop when the content script filled no code field", async () => {
    const { d, request } = deps(true);
    await handleInternal(inline("a"), content, d);
    expect(request).toHaveBeenCalledWith("copy", { id: "a", field: "totp" });
  });

  it("does not copy when a code field was filled, or the setting is off", async () => {
    const on = deps();
    await handleInternal(inline("a"), content, on.d);
    expect(on.request).not.toHaveBeenCalledWith("copy", expect.anything());
    const off = deps(true, false);
    await handleInternal(call("fill", { id: "a" }), popup, off.d);
    expect(off.request).not.toHaveBeenCalledWith("copy", expect.anything());
  });

  it("copies after a popup fill the tab reports without a code field", async () => {
    const { d, request } = deps(true);
    await handleInternal(call("fill", { id: "a" }), popup, d);
    expect(request).toHaveBeenCalledWith("copy", { id: "a", field: "totp" });
  });
});

describe("popup fill into an embedded login frame", () => {
  it("checks the item against the frame's URL and fills only that frame", async () => {
    const ad = { id: 7, url: "https://ads.test/banner", frameId: 2 };
    const login = { id: 7, url: "https://idmsa.id.test/signin", frameId: 5 };
    const { d, request, deliverFill } = deps(false, true, [ad, login]);
    const res = await handleInternal(call("fill", { id: "a" }), popup, d);
    expect(res).toEqual({ ok: true, result: { filled: true } });
    expect(request).toHaveBeenCalledWith("fill", { id: "a", url: login.url });
    expect(deliverFill).toHaveBeenCalledOnce();
    expect(deliverFill).toHaveBeenCalledWith(expect.objectContaining(login), creds);
  });

  it("asks the desktop for nothing when no frame has a login form", async () => {
    const { d, request } = deps(false, true, []);
    const res = await handleInternal(call("fill", { id: "a" }), popup, d);
    expect(res).toEqual({ ok: true, result: { filled: false } });
    expect(request).not.toHaveBeenCalledWith("fill", expect.anything());
  });
});

describe("fillTab", () => {
  it("sends only the chosen field to the tab", async () => {
    const { d, deliverFill } = deps();
    await fillTab(d, { ...TOP, ticket: "test-0", page: "7.doc" }, "a", "username");
    expect(deliverFill).toHaveBeenCalledWith(
      expect.objectContaining(TOP),
      { username: "u", password: null, totp: null },
      "username",
    );
  });
});

describe("popup search on another site", () => {
  it("adds the site only on the popup's request, never a page's", async () => {
    const { d, request } = deps();
    request.mockRejectedValueOnce(new BridgeError("url_mismatch"));
    const action = { id: "a", add_site: true, vault: "v", revision: "r" };
    await handleInternal(call("fill", action), popup, d);
    expect(request).toHaveBeenCalledWith("fill", { ...action, url: TOP.url });
    request.mockClear();
    await handleInternal(call("fill", { id: "a", add_site: true, ticket: "test-0" }), content, d);
    expect(request).toHaveBeenCalledWith("fill", { id: "a", url: content.url });
  });

  it("searches with the tab's URL, and without one off web pages", async () => {
    const { d, request } = deps();
    await handleInternal(call("search", { query: "git" }), popup, d);
    expect(request).toHaveBeenCalledWith("search", { query: "git", url: TOP.url });
    d.activeTab = async () => ({ id: 8, url: "chrome://settings" });
    const res = await handleInternal(call("search", { query: "git" }), popup, d);
    expect(res.ok).toBe(true);
    expect(request).toHaveBeenLastCalledWith("search", { query: "git" });
  });
});

it.each([true, false])(
  "tries matching frames before offering a site in either claim order (%s)",
  async (reverse) => {
    const ad = { ...TOP, frameId: 2, url: "https://ads.test/form" };
    const good = { ...TOP, frameId: 4, url: "https://auth.test/login" };
    const { d, request, deliverFill } = deps(false, true, reverse ? [ad, good] : [good, ad]);
    await handleInternal(call("fill", { id: "a", add_site: true }), popup, d);
    expect(
      request.mock.calls.some(([, params]) => (params as { add_site?: boolean }).add_site),
    ).toBe(false);
    expect(deliverFill).toHaveBeenCalledOnce();
    expect(deliverFill).toHaveBeenCalledWith(expect.objectContaining(good), creds);
  },
);

it("does not deliver, remember or copy after tab activation during a delayed fill", async () => {
  const { d, request, deliverFill } = deps(true);
  const started = Promise.withResolvers<void>();
  const gate = Promise.withResolvers<Credentials>();
  request.mockImplementationOnce(() => {
    started.resolve();
    return gate.promise;
  });
  const result = handleInternal(call("fill", { id: "a" }), popup, d);
  await started.promise;
  d.activeTab = async () => ({ ...TOP, id: 8 });
  gate.resolve(creds);
  await result;
  expect(deliverFill).not.toHaveBeenCalled();
  expect(await d.recent?.get(TOP.id)).toBeNull();
  expect(request).not.toHaveBeenCalledWith("copy", expect.anything());
});

it("offers the unmatched receivers without writing and adds only the separately selected address", async () => {
  const forms = [
    { ...TOP, frameId: 2, url: "https://first.test/login" },
    { ...TOP, frameId: 9, url: "https://second.test/enter?q=private" },
  ];
  const { d, request, deliverFill } = deps(false, true, forms);
  request.mockImplementation(async (_method, params) => {
    if (!(params as { add_site?: boolean }).add_site) throw new BridgeError("url_mismatch");
    return creds;
  });
  const action = { id: "a", add_site: true, vault: "v", revision: "r" };
  const first = await handleInternal(call("fill", action), popup, d);
  expect(first).toMatchObject({
    ok: true,
    result: {
      filled: false,
      choices: [
        { site: "https://first.test/login", ticket: "test-2", top: "https://id.test" },
        { site: "https://second.test/enter", ticket: "test-9", top: "https://id.test" },
      ],
    },
  });
  expect(JSON.stringify(first)).not.toContain("private");
  const writes = () => request.mock.calls.filter(([, p]) => (p as { add_site?: boolean }).add_site);
  expect(writes()).toHaveLength(0);
  expect(deliverFill).not.toHaveBeenCalled();
  forms.reverse();
  await handleInternal(call("fill", { ...action, ticket: "test-9" }), popup, d);
  expect(writes()).toEqual([["fill", { ...action, url: "https://second.test/enter?q=private" }]]);
  expect(deliverFill).toHaveBeenCalledWith(expect.objectContaining({ frameId: 9 }), creds);
});

it.each(["tab", "reload"])(
  "binds the popup row to the tab and top document before %s",
  async (change) => {
    const { d, request, deliverFill } = deps();
    const listed = await handleInternal(call("search", { query: "a" }), popup, d);
    const page = (listed as { result: { items: { page: string }[] } }).result.items[0]?.page;
    expect(page).toBe("7.doc");
    if (change === "tab") d.activeTab = async () => ({ ...TOP, id: 8 });
    else d.probe = async () => "new-document";
    await handleInternal(call("fill", { id: "a", page, add_site: true }), popup, d);
    expect(request).not.toHaveBeenCalledWith("fill", expect.anything());
    expect(deliverFill).not.toHaveBeenCalled();
  },
);
