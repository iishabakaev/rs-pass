import { randomId } from "@/lib/request-id";
/** Page-world end of the passkey channel: one pending entry per WebAuthn call. */
import { receiveChannel } from "./channel-handshake";
import { type Outcome, type PageOp, pageAbort, pageRequest, parseExtReply } from "./page-messages";

type Json = Record<string, unknown>;

/** No ack in time = no live isolated script (e.g. extension updated): use the browser. */
const ACK_TIMEOUT_MS = 2_000;
const DEFAULT_TIMEOUT_MS = 300_000;
const MIN_TIMEOUT_MS = 30_000;
const MAX_TIMEOUT_MS = 600_000;

export type PageOutcome = Outcome | { kind: "aborted"; reason: unknown };

/** WebAuthn `timeout` is a hint; clamp it like browsers do. */
function clampTimeout(hint: unknown): number {
  if (typeof hint !== "number" || !Number.isFinite(hint)) return DEFAULT_TIMEOUT_MS;
  return Math.min(Math.max(hint, MIN_TIMEOUT_MS), MAX_TIMEOUT_MS);
}

interface Pending {
  acked: boolean;
  settle: (outcome: PageOutcome) => void;
}

export class PageTransport {
  #win: Window;
  #channel: () => string | null;
  #pending = new Map<string, Pending>();

  constructor(win: Window) {
    this.#win = win;
    this.#channel = receiveChannel(win.document);
    win.addEventListener("message", (e) => this.#onMessage(e));
  }

  get ready(): boolean {
    return this.#channel() !== null;
  }

  request(
    op: PageOp,
    options: Json,
    signal?: AbortSignal | null,
    conditional = false,
  ): Promise<PageOutcome> {
    if (signal?.aborted) return Promise.resolve({ kind: "aborted", reason: signal.reason });
    const channel = this.#channel();
    if (!channel) return Promise.resolve({ kind: "fallback" });
    const id = randomId();
    return new Promise((resolve) => {
      const timers: ReturnType<typeof setTimeout>[] = [];
      const settle = (outcome: PageOutcome) => {
        if (!this.#pending.delete(id)) return;
        for (const t of timers) clearTimeout(t);
        signal?.removeEventListener("abort", onAbort);
        resolve(outcome);
      };
      const cancel = (outcome: PageOutcome) => {
        this.#post(pageAbort(channel, id));
        settle(outcome);
      };
      const onAbort = () => cancel({ kind: "aborted", reason: signal?.reason });
      this.#pending.set(id, { acked: false, settle });
      timers.push(
        setTimeout(() => {
          if (this.#pending.get(id)?.acked === false) cancel({ kind: "fallback" });
        }, ACK_TIMEOUT_MS),
      );
      // Conditional mediation stays pending while the user is using the rest of the page.
      if (!conditional) {
        timers.push(
          setTimeout(
            () => cancel({ kind: "error", name: "NotAllowedError" }),
            clampTimeout(options.timeout),
          ),
        );
      }
      signal?.addEventListener("abort", onAbort, { once: true });
      this.#post(pageRequest(channel, id, op, options, conditional));
    });
  }

  #onMessage(e: MessageEvent): void {
    const channel = this.#channel();
    if (e.source !== this.#win || !channel) return;
    const reply = parseExtReply(e.data, channel);
    const pending = reply && this.#pending.get(reply.id);
    if (!reply || !pending) return;
    if ("ack" in reply) pending.acked = true;
    else pending.settle(reply.outcome);
  }

  #post(msg: unknown): void {
    this.#win.postMessage(msg, this.#win.location.origin);
  }
}
