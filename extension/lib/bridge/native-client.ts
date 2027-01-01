import type { DiagnosticEvent } from "../diagnostics";
import { IOS_SAFARI } from "../ios-safari";
import type { PairTokenStore } from "./pair-token";
import {
  type AgentFillEvent,
  type DesktopEvent,
  type ErrorCode,
  type Method,
  type Params,
  parseInbound,
  type Result,
} from "./protocol";

export class BridgeError extends Error {
  readonly code: ErrorCode;
  constructor(code: ErrorCode) {
    super(code);
    this.code = code;
  }
}

/** Minimal view of a native port; the background adapts `browser.runtime.Port` to it. */
export interface NativePort {
  post(msg: unknown): void;
  close(): void;
  onMessage(cb: (msg: unknown) => void): void;
  /** `error` is the browser's disconnect reason, if any. */
  onDisconnect(cb: (error: string | undefined) => void): void;
}

interface NativeClientOptions {
  connect: () => NativePort;
  onEvent: (event: DesktopEvent) => void;
  onAgentFill?: (request: AgentFillEvent) => void;
  /** Delays before reconnect attempts after an unexpected disconnect; last one repeats. */
  reconnectDelaysMs?: readonly number[];
  /** Where this installation's pairing token lives; sent with every request. */
  tokens?: PairTokenStore;
  onDiagnostic?: (event: DiagnosticEvent) => void;
  /** A successful authenticated response; diagnostics pushes never trigger it. */
  onReady?: (method: Method) => void;
  onUnpaired?: () => void;
}

export const PAIR_TIMEOUT_MS = 130_000;
export const REQUEST_TIMEOUT_MS = 10_000;

/** A sync of every vault waits for servers and peers (the desktop's transport timeouts). */
export const SYNC_TIMEOUT_MS = 130_000;
export const BROWSER_FILL_TIMEOUT_MS = 130_000;

const timeoutFor = (method: Method): number =>
  method === "pair"
    ? PAIR_TIMEOUT_MS
    : method === "sync"
      ? SYNC_TIMEOUT_MS
      : method === "browser_fill_claim" || method === "safari_fill_claim"
        ? BROWSER_FILL_TIMEOUT_MS
        : REQUEST_TIMEOUT_MS;

/** Browsers report a missing or disallowed host manifest with these messages. */
export function classifyDisconnect(error: string | undefined): ErrorCode {
  if (error && /not found|no such native application|forbidden/i.test(error)) {
    return "host_missing";
  }
  return "desktop_not_running";
}

interface Pending {
  method: Method;
  tokenGeneration: number;
  resolve: (result: unknown) => void;
  reject: (err: BridgeError) => void;
  timer: ReturnType<typeof setTimeout>;
}

const DEFAULT_DELAYS = [1_000, 2_000, 5_000, 15_000, 60_000];

/** Owns the native port: request ids, per-method timeouts, reconnect, event dispatch. */
export class NativeClient {
  #opts: NativeClientOptions;
  #port: NativePort | null = null;
  #nextId = 1;
  #pending = new Map<number, Pending>();
  #attempt = 0;
  #reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  /** Pairing token; `undefined` until loaded from the store. */
  #token: string | null | undefined;
  #tokenLoaded: Promise<void> | null = null;
  #tokenGeneration = 0;

  constructor(opts: NativeClientOptions) {
    this.#opts = opts;
    if (!opts.tokens) this.#token = null;
  }

  request<M extends Method>(method: M, params: Params<M>): Promise<Result<M>> {
    if (this.#token !== undefined) return this.#send(method, params);
    this.#tokenLoaded ??= (this.#opts.tokens?.load() ?? Promise.resolve(null)).then(
      (token) => {
        this.#token ??= token;
      },
      () => {
        this.#token ??= null;
      },
    );
    return this.#tokenLoaded.then(() => this.#send(method, params));
  }

  #send<M extends Method>(method: M, params: Params<M>): Promise<Result<M>> {
    let port: NativePort;
    try {
      port = this.#ensurePort();
    } catch {
      this.#requestFailed(method, "host_missing");
      return Promise.reject(new BridgeError("host_missing"));
    }
    const id = this.#nextId++;
    return new Promise<Result<M>>((resolve, reject) => {
      const timer = setTimeout(
        () => this.#settle(id, new BridgeError("timeout")),
        IOS_SAFARI ? 60_000 : timeoutFor(method),
      );
      this.#pending.set(id, {
        method,
        tokenGeneration: this.#tokenGeneration,
        resolve: resolve as (r: unknown) => void,
        reject,
        timer,
      });
      const token = this.#token ? { token: this.#token } : {};
      try {
        port.post({ id, method, params, ...token });
      } catch {
        this.#settle(id, new BridgeError("desktop_not_running"));
      }
    });
  }

  #ensurePort(): NativePort {
    if (this.#port) return this.#port;
    if (this.#reconnectTimer) clearTimeout(this.#reconnectTimer);
    this.#reconnectTimer = null;
    const port = this.#opts.connect();
    port.onMessage((msg) => this.#onMessage(msg));
    port.onDisconnect((error) => this.#onDisconnect(port, error));
    this.#port = port;
    return port;
  }

  #onMessage(msg: unknown): void {
    this.#attempt = 0;
    const inbound = parseInbound(msg);
    if (!inbound) return;
    if (inbound.kind === "event") this.#opts.onEvent(inbound.event);
    else if (inbound.kind === "agent_fill") this.#opts.onAgentFill?.(inbound.request);
    else if (inbound.kind === "error") {
      const generation = this.#pending.get(inbound.id)?.tokenGeneration;
      if (inbound.code === "not_paired" && generation === this.#tokenGeneration)
        this.#setToken(null);
      this.#settle(inbound.id, new BridgeError(inbound.code));
    } else {
      const method = this.#pending.get(inbound.id)?.method;
      const generation = this.#pending.get(inbound.id)?.tokenGeneration;
      this.#settle(inbound.id, this.#takeToken(inbound.id, inbound.result));
      const reportsPairing = method === "status" || method === "pair";
      const paired =
        typeof inbound.result === "object" &&
        inbound.result !== null &&
        "paired" in inbound.result &&
        inbound.result.paired === true;
      if (reportsPairing && !paired && generation === this.#tokenGeneration) this.#setToken(null);
      if (
        this.#token &&
        method &&
        method !== "safari_fill_poll" &&
        method !== "diagnostics_push" &&
        (!reportsPairing || paired)
      )
        this.#opts.onReady?.(method);
    }
  }

  /** A `pair` result carries the new token once; it stays here, never reaches callers. */
  #takeToken(id: number, result: unknown): unknown {
    if (this.#pending.get(id)?.method !== "pair") return result;
    if (typeof result !== "object" || result === null || !("token" in result)) return result;
    const { token, ...rest } = result as { token: unknown };
    if (typeof token === "string") this.#setToken(token);
    return rest;
  }

  #setToken(token: string | null): void {
    if (this.#token === token) return;
    this.#token = token;
    this.#tokenGeneration++;
    if (token === null) this.#opts.onUnpaired?.();
    const store = this.#opts.tokens;
    void (token ? store?.save(token) : store?.clear())?.catch(() => {
      // kept in memory for this session; the next start pairs again
    });
  }

  #settle(id: number, outcome: unknown): void {
    const pending = this.#pending.get(id);
    if (!pending) return;
    this.#pending.delete(id);
    clearTimeout(pending.timer);
    if (outcome instanceof BridgeError) {
      this.#requestFailed(pending.method, outcome.code);
      pending.reject(outcome);
    } else pending.resolve(outcome);
  }

  #requestFailed(method: Method, code: ErrorCode): void {
    if (method !== "diagnostics_push" && method !== "safari_fill_poll") {
      this.#opts.onDiagnostic?.({ event: "request_failed", method, code });
    }
  }

  #onDisconnect(port: NativePort, error: string | undefined): void {
    if (this.#port !== port) return;
    this.#port = null;
    const code = classifyDisconnect(error);
    this.#opts.onDiagnostic?.({ event: "disconnected", method: null, code });
    for (const id of [...this.#pending.keys()]) this.#settle(id, new BridgeError(code));
    if (code !== "host_missing") this.#scheduleReconnect();
  }

  #scheduleReconnect(): void {
    const delays = this.#opts.reconnectDelaysMs ?? DEFAULT_DELAYS;
    const delay = delays[Math.min(this.#attempt, delays.length - 1)] ?? 60_000;
    this.#attempt++;
    this.#reconnectTimer = setTimeout(() => {
      this.#reconnectTimer = null;
      try {
        if (!this.#port) this.#ensurePort();
      } catch {
        // connectNative threw (permission or host missing); next request retries
      }
    }, delay);
  }

  /** Test/shutdown hook: drops the port without reconnecting. */
  close(): void {
    if (this.#reconnectTimer) clearTimeout(this.#reconnectTimer);
    this.#reconnectTimer = null;
    const port = this.#port;
    this.#port = null;
    port?.close();
    for (const id of [...this.#pending.keys()])
      this.#settle(id, new BridgeError("desktop_not_running"));
  }
}
