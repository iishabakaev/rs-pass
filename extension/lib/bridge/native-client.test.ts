import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DiagnosticBuffer, type DiagnosticEvent, diagnosticText } from "../diagnostics";
import {
  BROWSER_FILL_TIMEOUT_MS,
  type BridgeError,
  classifyDisconnect,
  NativeClient,
  type NativePort,
  PAIR_TIMEOUT_MS,
  REQUEST_TIMEOUT_MS,
  SYNC_TIMEOUT_MS,
} from "./native-client";
import type { PairTokenStore } from "./pair-token";
import type { AgentFillEvent, DesktopEvent, Method } from "./protocol";

class FakePort implements NativePort {
  sent: unknown[] = [];
  closed = false;
  #msg: ((m: unknown) => void) | null = null;
  #disc: ((e: string | undefined) => void) | null = null;
  post(msg: unknown) {
    this.sent.push(msg);
  }
  close() {
    this.closed = true;
  }
  onMessage(cb: (m: unknown) => void) {
    this.#msg = cb;
  }
  onDisconnect(cb: (e: string | undefined) => void) {
    this.#disc = cb;
  }
  receive(m: unknown) {
    this.#msg?.(m);
  }
  drop(error?: string) {
    this.#disc?.(error);
  }
}

function setup(
  tokens?: PairTokenStore,
  observers: {
    onDiagnostic?: (event: DiagnosticEvent) => void;
    onReady?: (method: Method) => void;
    onUnpaired?: () => void;
    onAgentFill?: (request: AgentFillEvent) => void;
  } = {},
) {
  const ports: FakePort[] = [];
  const events: DesktopEvent[] = [];
  const client = new NativeClient({
    connect: () => {
      const p = new FakePort();
      ports.push(p);
      return p;
    },
    onEvent: (e) => events.push(e),
    reconnectDelaysMs: [100],
    tokens,
    ...observers,
  });
  return { client, ports, events, port: () => ports.at(-1) as FakePort };
}

const codeOf = (p: Promise<unknown>) =>
  p.then(
    () => "resolved",
    (e: BridgeError) => e.code,
  );

it("records only safe failure metadata, and diagnostic pushes never feed back into recording", async () => {
  const buffer = new DiagnosticBuffer("0.1.0", () => 1);
  const { client, port } = setup(undefined, { onDiagnostic: (entry) => buffer.record(entry) });
  const failed = codeOf(
    client.request("login_save", {
      username: "private-user",
      password: "private-password",
      url: "https://private.test/secret",
    }),
  );
  port().receive({ id: 1, error: { code: "private-error", message: "private-password" } });
  expect(await failed).toBe("internal");
  port().drop("exited at /private/path with private-password");
  expect(buffer.snapshot().entries).toEqual([
    { at: 1, event: "request_failed", method: "login_save", code: "internal" },
    { at: 1, event: "disconnected", method: null, code: "desktop_not_running" },
  ]);
  expect(diagnosticText(buffer.snapshot())).not.toContain("private");
  const pushed = codeOf(client.request("diagnostics_push", buffer.snapshot()));
  port().receive({ id: 2, error: { code: "invalid_request" } });
  expect(await pushed).toBe("invalid_request");
  expect(buffer.snapshot().entries).toHaveLength(2);
  client.close();
});

it("signals diagnostic delivery only after authenticated replies, excluding pushes", async () => {
  const ready = vi.fn();
  const { client, port } = setup(undefined, { onReady: ready });
  const status = client.request("status", {});
  port().receive({ id: 1, result: { version: 2, paired: false, unlocked: false } });
  await status;
  expect(ready).not.toHaveBeenCalled();
  const pair = client.request("pair", { code: "123456" });
  port().receive({ id: 2, result: { paired: true, token: "private-pair-token" } });
  await pair;
  expect(ready).toHaveBeenCalledExactlyOnceWith("pair");
  const pushed = client.request("diagnostics_push", { version: "0.1.0", entries: [] });
  port().receive({ id: 3, result: null });
  await pushed;
  expect(ready).toHaveBeenCalledTimes(1);
  client.close();
});

it("drops a revoked token on status without signaling authenticated delivery", async () => {
  const ready = vi.fn();
  const unpaired = vi.fn();
  const store = memoryStore("revoked-token");
  const { client, port } = setup(store, { onReady: ready, onUnpaired: unpaired });
  const status = client.request("status", {});
  await vi.waitFor(() => expect(port().sent).toHaveLength(1));
  port().receive({ id: 1, result: { version: 2, paired: false, unlocked: true } });
  await status;
  expect(ready).not.toHaveBeenCalled();
  expect(unpaired).toHaveBeenCalledOnce();
  expect(store.value).toBeNull();
  client.close();
});

it.each(["status", "not_paired"] as const)(
  "a late %s reply cannot revoke a newer approved pairing",
  async (oldReply) => {
    const store = memoryStore("old-token");
    const unpaired = vi.fn();
    const { client, port } = setup(store, { onUnpaired: unpaired });
    const old = codeOf(client.request("status", {}));
    const pair = client.request("pair", { code: "123456" });
    await vi.waitFor(() => expect(port().sent).toHaveLength(2));
    port().receive({ id: 2, result: { paired: true, token: "new-token" } });
    await pair;
    port().receive(
      oldReply === "status"
        ? { id: 1, result: { version: 2, paired: false, unlocked: true } }
        : { id: 1, error: { code: "not_paired" } },
    );
    await old;
    expect(store.value).toBe("new-token");
    expect(unpaired).not.toHaveBeenCalled();
    const next = client.request("status", {});
    expect(port().sent.at(-1)).toMatchObject({ token: "new-token" });
    port().receive({ id: 3, result: { version: 2, paired: true, unlocked: true } });
    await next;
    client.close();
  },
);

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

function memoryStore(initial: string | null): PairTokenStore & { value: string | null } {
  const store = {
    value: initial,
    load: async () => store.value,
    save: async (t: string) => {
      store.value = t;
    },
    clear: async () => {
      store.value = null;
    },
  };
  return store;
}

describe("NativeClient pairing token", () => {
  it("keeps the token from its own pair result and sends it with later requests", async () => {
    const store = memoryStore(null);
    const { client, port } = setup(store);
    const pair = client.request("pair", { code: "123456" });
    await vi.waitFor(() => expect(port().sent).toHaveLength(1));
    expect(port().sent[0]).toEqual({ id: 1, method: "pair", params: { code: "123456" } });
    port().receive({ id: 1, result: { paired: true, token: "tok-1" } });
    await expect(pair).resolves.toEqual({ paired: true });
    expect(store.value).toBe("tok-1");
    void client.request("status", {});
    expect(port().sent[1]).toEqual({ id: 2, method: "status", params: {}, token: "tok-1" });
  });

  it("loads a stored token before the first request and drops it on not_paired", async () => {
    const store = memoryStore("tok-old");
    const { client, port } = setup(store);
    const status = client.request("search", { query: "a" });
    await vi.waitFor(() => expect(port().sent).toHaveLength(1));
    expect(port().sent[0]).toMatchObject({ token: "tok-old" });
    port().receive({ id: 1, error: { code: "not_paired" } });
    expect(await codeOf(status)).toBe("not_paired");
    expect(store.value).toBeNull();
    void client.request("status", {});
    expect(port().sent[1]).not.toHaveProperty("token");
  });

  it("ignores a token in any result but its own pair request", async () => {
    const store = memoryStore(null);
    const { client, port } = setup(store);
    const status = client.request("status", {});
    await vi.waitFor(() => expect(port().sent).toHaveLength(1));
    port().receive({ id: 1, result: { version: 2, paired: true, unlocked: true, token: "x" } });
    await status;
    expect(store.value).toBeNull();
  });
});

describe("NativeClient", () => {
  it("matches responses to requests by id", async () => {
    const { client, port } = setup();
    const a = client.request("search", { query: "a" });
    const b = client.request("status", {});
    expect(port().sent).toEqual([
      { id: 1, method: "search", params: { query: "a" } },
      { id: 2, method: "status", params: {} },
    ]);
    port().receive({ id: 2, result: { version: 1, paired: true, unlocked: false } });
    port().receive({ id: 1, result: { items: [] } });
    await expect(a).resolves.toEqual({ items: [] });
    await expect(b).resolves.toEqual({ version: 1, paired: true, unlocked: false });
  });

  it("rejects with the desktop error code; unknown codes become internal", async () => {
    const { client, port } = setup();
    const a = client.request("suggest", { url: "https://a.test" });
    const b = client.request("status", {});
    port().receive({ id: 1, error: { code: "not_paired" } });
    port().receive({ id: 2, error: { code: "weird" } });
    expect(await codeOf(a)).toBe("not_paired");
    expect(await codeOf(b)).toBe("internal");
  });

  it("ignores unknown ids and malformed frames", async () => {
    const { client, port } = setup();
    const a = client.request("status", {});
    port().receive({ id: 99, result: null });
    port().receive("junk");
    port().receive({ id: 1, result: { version: 1, paired: false, unlocked: false } });
    await expect(a).resolves.toMatchObject({ paired: false });
  });

  it("times out after 10 s, pair after 130 s", async () => {
    const { client } = setup();
    const status = codeOf(client.request("status", {}));
    const pair = codeOf(client.request("pair", { code: "123456" }));
    vi.advanceTimersByTime(REQUEST_TIMEOUT_MS);
    expect(await status).toBe("timeout");
    vi.advanceTimersByTime(PAIR_TIMEOUT_MS - REQUEST_TIMEOUT_MS - 1);
    let settled = false;
    void pair.then(() => {
      settled = true;
    });
    await Promise.resolve();
    expect(settled).toBe(false);
    vi.advanceTimersByTime(1);
    expect(await pair).toBe("timeout");
  });

  it("gives a sync as long as the desktop's own timeouts", async () => {
    const { client } = setup();
    const sync = codeOf(client.request("sync", {}));
    let settled = false;
    void sync.then(() => {
      settled = true;
    });
    vi.advanceTimersByTime(SYNC_TIMEOUT_MS - 1);
    await Promise.resolve();
    expect(settled).toBe(false);
    vi.advanceTimersByTime(1);
    expect(await sync).toBe("timeout");
  });

  it("forwards desktop events", () => {
    const { client, port, events } = setup();
    void client.request("status", {});
    port().receive({ event: "locked" });
    port().receive({ event: "unlocked" });
    expect(events).toEqual(["locked", "unlocked"]);
  });

  it("rejects pending requests on disconnect and reconnects", async () => {
    const { client, ports, port } = setup();
    const a = codeOf(client.request("status", {}));
    port().drop("Native host has exited.");
    expect(await a).toBe("desktop_not_running");
    expect(ports).toHaveLength(1);
    vi.advanceTimersByTime(100);
    expect(ports).toHaveLength(2);
  });

  it("does not reconnect when the host is not installed", async () => {
    const { client, ports, port } = setup();
    const a = codeOf(client.request("status", {}));
    port().drop("Specified native messaging host not found.");
    expect(await a).toBe("host_missing");
    vi.advanceTimersByTime(10_000);
    expect(ports).toHaveLength(1);
    void client.request("status", {});
    expect(ports).toHaveLength(2);
  });
});

describe("classifyDisconnect", () => {
  it.each([
    ["Specified native messaging host not found.", "host_missing"],
    ["Access to the specified native messaging host is forbidden.", "host_missing"],
    ["No such native application dev.rs_pass.bridge", "host_missing"],
    ["Native host has exited.", "desktop_not_running"],
    [undefined, "desktop_not_running"],
  ])("%s → %s", (msg, code) => {
    expect(classifyDisconnect(msg)).toBe(code);
  });
});

it("routes bounded native AI events separately from lock/unlock, rejecting malformed payloads", () => {
  const onAgentFill = vi.fn();
  const { client, port, events } = setup(undefined, { onAgentFill });
  void client.request("status", {}).catch(() => {});
  const event = {
    event: "agent_fill",
    ticket: "f7ba7423-29f9-4b48-8079-815cc71ecbc9",
    url: "https://bank.test/login",
  };
  port().receive(event);
  for (const bad of [
    { ticket: "not-a-ticket" },
    { url: "https://user:pass@bank.test/" },
    { url: "file:///private" },
    { url: `https://bank.test/${"a".repeat(2048)}` },
    { url: "https://bank.test/\\u202e".replace("\\u202e", "\u202e") },
    { url: "https://bank.test/\n" },
    { url: "not-a-url" },
  ])
    port().receive({ ...event, ...bad });
  expect(onAgentFill).toHaveBeenCalledExactlyOnceWith({ ticket: event.ticket, url: event.url });
  expect(events).toEqual([]);
  client.close();
});

it("waits for native AI approval with the extended claim timeout, without resending", async () => {
  vi.useFakeTimers();
  const { client, port } = setup();
  const claimed = codeOf(
    client.request("browser_fill_claim", { ticket: "ticket", url: "https://bank.test/" }),
  );
  await vi.advanceTimersByTimeAsync(REQUEST_TIMEOUT_MS);
  expect(port().sent).toHaveLength(1);
  await vi.advanceTimersByTimeAsync(BROWSER_FILL_TIMEOUT_MS - REQUEST_TIMEOUT_MS);
  expect(await claimed).toBe("timeout");
  expect(port().sent).toHaveLength(1);
  client.close();
  vi.useRealTimers();
});

it("retains only a valid explicit iframe target on secret-free native events", () => {
  const onAgentFill = vi.fn();
  const { client, port, events } = setup(undefined, { onAgentFill });
  void client.request("status", {}).catch(() => {});
  const event = {
    event: "agent_fill",
    ticket: "f7ba7423-29f9-4b48-8079-815cc71ecbc9",
    url: "https://bank.test/login",
    frame: { id: 4, url: "https://identity.bank.test/signin" },
  };
  port().receive(event);
  for (const frame of [
    null,
    {},
    { id: 0, url: event.frame.url },
    { id: -1, url: event.frame.url },
    { id: 1.5, url: event.frame.url },
    { id: 2147483648, url: event.frame.url },
    { id: "4", url: event.frame.url },
    { id: 4, url: "https://user:pass@identity.bank.test/" },
    { id: 4, url: "https://identity.bank.test" },
    { id: 4, url: "file:///private" },
    { id: 4, url: `https://identity.bank.test/${"a".repeat(2048)}` },
    { id: 4, url: "https://identity.bank.test/\u202e" },
    { id: 4, url: "https://identity.bank.test/\n" },
  ])
    port().receive({ ...event, frame });
  expect(onAgentFill).toHaveBeenCalledExactlyOnceWith({
    ticket: event.ticket,
    url: event.url,
    frame: event.frame,
  });
  expect(events).toEqual([]);
  client.close();
});
