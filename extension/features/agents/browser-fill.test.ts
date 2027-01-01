import { describe, expect, it, vi } from "vitest";
import { BridgeError } from "@/lib/bridge/native-client";
import type { AgentFillEvent } from "@/lib/bridge/protocol";
import { authorize } from "@/lib/bridge/sender-policy";
import { AgentBrowserFill, safariFillPoll } from "./browser-fill";

const event: AgentFillEvent = {
  ticket: "f7ba7423-29f9-4b48-8079-815cc71ecbc9",
  url: "https://bank.test/login",
};
const tab = { id: 7, url: event.url };
const credentials = { username: "user", password: "password", totp: "123456" };

function setup() {
  const request = vi.fn(
    async (method: string, _params: unknown): Promise<unknown> =>
      method === "browser_fill_claim" ? credentials : null,
  );
  const activeTab = vi.fn(async () => tab as { id?: number; url?: string } | undefined);
  const locate = vi.fn(async () => [{ ...tab, frameId: 0 }]);
  const deliverFill = vi.fn(async () => ({ filled: true, totpWanted: true }));
  const deps = { client: { request }, activeTab, locate, deliverFill };
  let now = 1;
  const fill = new AgentBrowserFill(
    deps as ConstructorParameters<typeof AgentBrowserFill>[0],
    () => now,
  );
  return {
    fill,
    request,
    activeTab,
    locate,
    deliverFill,
    expire: () => {
      now += 150_000;
    },
  };
}

it("fills only the active top-level approved URL, returning no secret through completion", async () => {
  const d = setup();
  await d.fill.fill(event);
  expect(d.request.mock.calls).toEqual([
    ["browser_fill_claim", event],
    ["browser_fill_done", { ticket: event.ticket, status: "filled" }],
  ]);
  expect(d.deliverFill).toHaveBeenCalledExactlyOnceWith(
    { ...tab, frameId: 0 },
    credentials,
    undefined,
    true,
  );
  expect(JSON.stringify(d.request.mock.calls)).not.toContain("password");
  // totpWanted never triggers copy, consume_hotp, or any other native call.
});

it("keeps both claim and completion inaccessible to popup and content messages", () => {
  for (const method of [
    "browser_fill_claim",
    "browser_fill_done",
    "safari_fill_poll",
    "safari_fill_claim",
    "safari_fill_done",
  ] as const) {
    const msg = { type: "bridge", method, params: { ...event } } as const;
    expect(authorize(msg, { kind: "popup" })).toEqual({ ok: false, error: "invalid_request" });
    expect(authorize(msg, { kind: "content", tabId: 7, url: event.url })).toEqual({
      ok: false,
      error: "forbidden",
    });
  }
});

it("polls Safari for the exact active tab and binds a one-shot acknowledgement", async () => {
  const d = setup();
  const request = vi.fn(async (method: string, _params: unknown): Promise<unknown> => {
    if (method === "safari_fill_poll") return [{ ...event, remaining_ms: 30_000 }];
    if (method === "safari_fill_claim") return credentials;
    return null;
  });
  const deps = {
    activeTab: d.activeTab,
    locate: d.locate,
    deliverFill: d.deliverFill,
    client: { request },
    safari: true,
  } as ConstructorParameters<typeof AgentBrowserFill>[0];
  const poll = safariFillPoll(deps, new AgentBrowserFill(deps));
  d.activeTab.mockResolvedValueOnce(tab).mockResolvedValueOnce({ ...tab, id: tab.id + 1 });
  await poll();
  expect(request.mock.calls).toEqual([["safari_fill_poll", { url: event.url }]]);
  expect(d.deliverFill).not.toHaveBeenCalled();

  await poll();
  await vi.waitFor(() =>
    expect(d.deliverFill).toHaveBeenCalledExactlyOnceWith(
      { ...tab, frameId: 0 },
      credentials,
      undefined,
      true,
    ),
  );
  const claim = request.mock.calls.find(([method]) => method === "safari_fill_claim");
  if (!claim) throw new Error("Safari claim missing");
  const attempt = (claim[1] as { attempt: string }).attempt;
  expect(claim[1]).toEqual({ ...event, attempt });
  expect(request).toHaveBeenLastCalledWith("safari_fill_done", {
    ticket: event.ticket,
    attempt,
    status: "filled",
  });
});

describe("before a native claim", () => {
  it("ignores a different full URL, absent tab, or an iframe-only form", async () => {
    const d = setup();
    d.activeTab.mockResolvedValueOnce({ ...tab, url: `${event.url}?elsewhere` });
    await d.fill.fill(event);
    d.activeTab.mockResolvedValueOnce(undefined);
    await d.fill.fill({ ...event, ticket: crypto.randomUUID() });
    d.locate.mockResolvedValueOnce([{ ...tab, frameId: 2 }]);
    await d.fill.fill({ ...event, ticket: crypto.randomUUID() });
    expect(d.request).not.toHaveBeenCalled();
    expect(d.deliverFill).not.toHaveBeenCalled();
  });

  it("rechecks the active tab after locating a form", async () => {
    const d = setup();
    d.activeTab.mockResolvedValueOnce(tab).mockResolvedValueOnce({ ...tab, id: 8 });
    await d.fill.fill(event);
    expect(d.request).not.toHaveBeenCalled();
  });
});

it("refuses changed tab, navigation, or expiry while the native dialog was open", async () => {
  for (const change of ["tab", "url", "expiry"] as const) {
    const d = setup();
    d.request.mockImplementation(async (method) => {
      if (method === "browser_fill_claim") {
        if (change === "expiry") d.expire();
        else
          d.activeTab.mockResolvedValue({
            ...tab,
            ...(change === "tab" ? { id: 8 } : { url: `${event.url}?new` }),
          });
        return credentials;
      }
      return null;
    });
    await d.fill.fill(event);
    expect(d.deliverFill).not.toHaveBeenCalled();
    expect(d.request).toHaveBeenLastCalledWith("browser_fill_done", {
      ticket: event.ticket,
      status: "not_filled",
    });
  }
});

it("deduplicates concurrent events and retained replay tickets without retrying native calls", async () => {
  const d = setup();
  await Promise.all([d.fill.fill(event), d.fill.fill(event)]);
  await d.fill.fill(event);
  expect(d.request).toHaveBeenCalledTimes(2);
  expect(d.deliverFill).toHaveBeenCalledOnce();
  for (let n = 1; n < 17; n++) await d.fill.fill({ ...event, ticket: crypto.randomUUID() });
  expect(d.deliverFill).toHaveBeenCalledTimes(16);
});

it("reports known native refusals without delivering, and lost claims as unknown", async () => {
  for (const [code, status] of [
    ["denied", "not_filled"],
    ["locked", "not_filled"],
    ["timeout", "unknown"],
    ["desktop_not_running", "unknown"],
  ] as const) {
    const d = setup();
    d.request.mockRejectedValueOnce(new BridgeError(code));
    await d.fill.fill(event);
    expect(d.deliverFill).not.toHaveBeenCalled();
    expect(d.request).toHaveBeenLastCalledWith("browser_fill_done", {
      ticket: event.ticket,
      status,
    });
    expect(d.request).toHaveBeenCalledTimes(2);
  }
});

it("reports false fills and ambiguous delivery separately, never retrying completion", async () => {
  for (const ambiguous of [false, true]) {
    const d = setup();
    if (ambiguous) d.deliverFill.mockRejectedValueOnce(new Error("lost reply"));
    else d.deliverFill.mockResolvedValueOnce({ filled: false, totpWanted: false });
    d.request.mockImplementation(async (method) => {
      if (method === "browser_fill_claim") return credentials;
      throw new Error("completion reply lost");
    });
    await d.fill.fill(event);
    expect(d.request).toHaveBeenLastCalledWith("browser_fill_done", {
      ticket: event.ticket,
      status: ambiguous ? "unknown" : "not_filled",
    });
    expect(d.request).toHaveBeenCalledTimes(2);
    expect(d.deliverFill).toHaveBeenCalledOnce();
  }
});

const embedded: AgentFillEvent = {
  ...event,
  frame: { id: 4, url: "https://identity.bank.test/signin" },
};
const child = { id: tab.id, frameId: 4, url: embedded.frame?.url as string };

it("claims only the explicit embedded frame and rechecks it after native approval", async () => {
  const d = setup();
  d.locate.mockResolvedValue([{ ...tab, frameId: 0 }, child]);
  await d.fill.fill(embedded);
  expect(d.locate.mock.calls).toEqual([
    [tab, 4],
    [tab, 4],
  ]);
  expect(d.request.mock.calls).toEqual([
    ["browser_fill_claim", embedded],
    ["browser_fill_done", { ticket: event.ticket, status: "filled" }],
  ]);
  expect(d.deliverFill).toHaveBeenCalledExactlyOnceWith(child, credentials, undefined, true);
});

it("never claims a missing iframe, another frame ID or a changed full frame URL", async () => {
  for (const frames of [
    [{ ...tab, frameId: 0 }],
    [{ ...child, frameId: 5 }],
    [{ ...child, url: `${child.url}?changed` }],
    [],
  ]) {
    const d = setup();
    d.locate.mockResolvedValue(frames);
    await d.fill.fill(embedded);
    expect(d.request).not.toHaveBeenCalled();
    expect(d.deliverFill).not.toHaveBeenCalled();
  }
});

it("does not deliver after the approved iframe disappears or navigates, with no fallback", async () => {
  for (const frames of [
    [{ ...tab, frameId: 0 }],
    [{ ...child, frameId: 5 }],
    [{ ...child, url: `${child.url}#changed` }],
    [],
  ]) {
    const d = setup();
    d.locate.mockResolvedValueOnce([child]).mockResolvedValueOnce(frames);
    await d.fill.fill(embedded);
    expect(d.deliverFill).not.toHaveBeenCalled();
    expect(d.request).toHaveBeenLastCalledWith("browser_fill_done", {
      ticket: event.ticket,
      status: "not_filled",
    });
    expect(d.request).toHaveBeenCalledTimes(2);
  }
});

it("rechecks the active top-level tab after re-locating the approved child", async () => {
  const d = setup();
  d.locate.mockResolvedValueOnce([child]).mockImplementationOnce(async () => {
    d.activeTab.mockResolvedValue({ ...tab, url: `${tab.url}?changed` });
    return [child];
  });
  await d.fill.fill(embedded);
  expect(d.deliverFill).not.toHaveBeenCalled();
  expect(d.request).toHaveBeenLastCalledWith("browser_fill_done", {
    ticket: event.ticket,
    status: "not_filled",
  });
});

it("treats an iframe recheck failure as no delivery and a lost iframe delivery reply as unknown", async () => {
  for (const delivery of [false, true]) {
    const d = setup();
    d.locate.mockResolvedValue([child]);
    if (delivery) d.deliverFill.mockRejectedValueOnce(new Error("lost iframe reply"));
    else d.locate.mockResolvedValueOnce([child]).mockRejectedValueOnce(new Error("frame gone"));
    await d.fill.fill(embedded);
    expect(d.request).toHaveBeenLastCalledWith("browser_fill_done", {
      ticket: event.ticket,
      status: delivery ? "unknown" : "not_filled",
    });
    expect(d.request).toHaveBeenCalledTimes(2);
    expect(d.deliverFill).toHaveBeenCalledTimes(delivery ? 1 : 0);
  }
});
