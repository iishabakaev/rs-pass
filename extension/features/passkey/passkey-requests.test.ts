import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { InternalResponse } from "@/lib/bridge/internal";
import { PagePrompt } from "@/lib/prompt";
import { randomId } from "@/lib/request-id";
import type { FlowDeps } from "./flow";
import { CHANNEL_EVENT, type ExtReply, pageRequest } from "./page-messages";
import { PasskeyRequests } from "./passkey-requests";
import { PASSKEY_TAG } from "./prompt-views";

const accounts = [
  { id: "i1", credential_id: "Y3JlZA", user_name: "alice", user_display_name: null },
];
const credential = { id: "Y3JlZA", response: {} };

function setup(trusted: boolean) {
  const call = vi.fn(async (method: string): Promise<InternalResponse> => {
    if (method === "passkey_list") return { ok: true, result: { items: accounts } };
    if (method === "passkey_get") return { ok: true, result: { credential } };
    return { ok: false, error: "forbidden" };
  });
  const prompt = new PagePrompt(document, PASSKEY_TAG, trusted ? () => true : undefined);
  let channel = "";
  const grab = (e: Event) => {
    channel = (e as CustomEvent<string>).detail;
  };
  document.addEventListener(CHANNEL_EVENT, grab, { once: true });
  new PasskeyRequests(window, {
    call: call as unknown as FlowDeps["call"],
    prompt,
    host: location.hostname,
    waitUnlocked: () => new Promise(() => {}),
  });
  const replies: ExtReply[] = [];
  vi.spyOn(window, "postMessage").mockImplementation((m: unknown) => {
    replies.push(m as ExtReply);
  });
  /** What the page (or the page-world script) posts; jsdom's postMessage sets no `source`. */
  const post = (data: unknown, source: Window | null = window) =>
    window.dispatchEvent(new MessageEvent("message", { data, source }));
  return { call, prompt, replies, post, channel: () => channel };
}

const outcomes = (replies: ExtReply[]) =>
  replies.flatMap((r) => ("outcome" in r ? [r.outcome] : []));

describe("PasskeyRequests", () => {
  beforeEach(() => {
    document.querySelectorAll("rs-pass-passkey").forEach((n) => {
      n.remove();
    });
  });
  afterEach(() => vi.restoreAllMocks());

  it("a page-made request does nothing past the prompt without a real click", async () => {
    const s = setup(false);
    s.post(pageRequest(s.channel(), randomId(), "get", { challenge: "AQ" }));
    await vi.waitFor(() => expect(s.prompt.buttons.length).toBeGreaterThan(0));
    for (const b of s.prompt.buttons) b.click(); // synthetic: isTrusted = false
    await new Promise((r) => setTimeout(r, 0));
    expect(s.call.mock.calls.map((c) => c[0])).toEqual(["passkey_list"]);
    expect(outcomes(s.replies)).toEqual([]);
    expect(document.querySelector("rs-pass-passkey")?.shadowRoot).toBeNull();
  });

  it("ignores other frames, wrong channels and malformed messages", async () => {
    const s = setup(true);
    const id = randomId();
    s.post(pageRequest(s.channel(), id, "get", {}), null);
    s.post(pageRequest(randomId(), id, "get", {}));
    s.post({ ...pageRequest(s.channel(), "1", "get", {}) });
    s.post({ ...pageRequest(s.channel(), id, "get", {}), op: "delete" });
    await new Promise((r) => setTimeout(r, 0));
    expect(s.call).not.toHaveBeenCalled();
    expect(s.replies).toEqual([]);
  });

  it("acks, then answers with the credential of the clicked account", async () => {
    const s = setup(true);
    const id = randomId();
    s.post(pageRequest(s.channel(), id, "get", { challenge: "AQ" }));
    expect(s.replies[0]).toMatchObject({ id, ack: true });
    await vi.waitFor(() => expect(s.prompt.buttons.length).toBeGreaterThan(0));
    s.prompt.buttons.find((b) => b.textContent === "alice")?.click();
    await vi.waitFor(() => expect(outcomes(s.replies)).toHaveLength(1));
    expect(s.call).toHaveBeenCalledWith("passkey_get", {
      options: { challenge: "AQ" },
      credential_id: "Y3JlZA",
    });
    expect(outcomes(s.replies)).toEqual([{ kind: "credential", credential }]);
    expect(document.querySelector("rs-pass-passkey")).toBeNull();
  });

  it("an abort during a desktop call keeps the prompt from showing", async () => {
    const s = setup(true);
    let release: (r: InternalResponse) => void = () => {};
    s.call.mockImplementationOnce(() => new Promise((r) => (release = r)));
    const id = randomId();
    s.post(pageRequest(s.channel(), id, "get", {}));
    await vi.waitFor(() => expect(s.call).toHaveBeenCalledWith("passkey_list", expect.anything()));
    s.post({ ...pageRequest(s.channel(), id, "get", {}), op: "abort", options: undefined });
    release({ ok: true, result: { items: accounts } });
    await vi.waitFor(() => expect(outcomes(s.replies)).toHaveLength(1));
    expect(document.querySelector("rs-pass-passkey")).toBeNull();
    expect(s.call).not.toHaveBeenCalledWith("passkey_get", expect.anything());
  });

  it("'Use another device' answers fallback", async () => {
    const s = setup(true);
    s.post(pageRequest(s.channel(), randomId(), "get", {}));
    await vi.waitFor(() => expect(s.prompt.buttons.length).toBeGreaterThan(0));
    s.prompt.buttons.find((b) => b.textContent === "Use another device")?.click();
    await vi.waitFor(() => expect(outcomes(s.replies)).toEqual([{ kind: "fallback" }]));
    expect(s.call).not.toHaveBeenCalledWith("passkey_get", expect.anything());
  });
});
