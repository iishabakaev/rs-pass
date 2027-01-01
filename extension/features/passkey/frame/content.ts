import { browser } from "wxt/browser";
import type { WebAuthnJson } from "@/lib/bridge/protocol";
import { servePasskeyPage } from "../page-channel";
import type { Outcome, PageOp } from "../page-messages";
import { FRAME_PORT } from "./messages";
import { FramePolicy } from "./policy";

type Start = () => Promise<Outcome>;
/** Choosing this field row starts the account picker in the top document. */
export class FrameConditional {
  #pending: { start: Start; resolve: (outcome: Outcome) => void } | null = null;
  changed: () => void = () => {};

  wait(start: Start, signal: AbortSignal): Promise<Outcome> {
    return new Promise((resolve) => {
      const pending = { start, resolve };
      this.#pending = pending;
      signal.addEventListener(
        "abort",
        () => {
          if (this.#pending === pending) {
            this.#pending = null;
            this.changed();
          }
          resolve({ kind: "fallback" });
        },
        { once: true },
      );
      this.changed();
    });
  }

  choice(): (() => void) | null {
    const pending = this.#pending;
    if (!pending) return null;
    return () => {
      if (this.#pending !== pending) return;
      this.#pending = null;
      void pending
        .start()
        .catch((): Outcome => ({ kind: "fallback" }))
        .then(pending.resolve);
    };
  }
}

export function startEmbeddedPasskeys(win: Window): FrameConditional {
  const conditional = new FrameConditional();
  const policy = new FramePolicy(win);
  servePasskeyPage(win, async (req, signal) => {
    const context = policy.begin(req.op);
    if (!context) return { kind: "fallback" };
    const href = win.location.href;
    const verify = () =>
      !signal.aborted &&
      win.location.href === href &&
      policy.context(req.op)?.cross === context.cross;
    const start = () => run(req.op, req.options, context.cross, verify, signal);
    return req.conditional ? conditional.wait(start, signal) : start();
  });
  return conditional;
}

function run(
  op: PageOp,
  options: WebAuthnJson,
  cross: boolean,
  verify: () => boolean,
  signal: AbortSignal,
): Promise<Outcome> {
  if (!verify()) return Promise.resolve({ kind: "fallback" });
  return new Promise((resolve) => {
    const port = browser.runtime.connect({ name: FRAME_PORT });
    const finish = (outcome: Outcome) => {
      signal.removeEventListener("abort", abort);
      resolve(outcome);
      port.disconnect();
    };
    const abort = () => finish({ kind: "fallback" });
    signal.addEventListener("abort", abort, { once: true });
    port.onDisconnect.addListener(() => {
      signal.removeEventListener("abort", abort);
      resolve({ kind: "fallback" });
    });
    port.onMessage.addListener((message) => {
      if (message.type === "verify") port.postMessage({ type: "verified", valid: verify() });
      if (message.type === "outcome") finish(verify() ? message.outcome : { kind: "fallback" });
    });
    port.postMessage({ type: "start", op, options, cross });
  });
}
