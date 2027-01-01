import type { browser } from "wxt/browser";
import { BridgeError, type NativeClient } from "@/lib/bridge/native-client";
import type { Method, Params, Result } from "@/lib/bridge/protocol";
import { embeddedSender, webAuthnOptions } from "@/lib/bridge/sender-policy";
import { CANCEL } from "@/lib/prompt";
import { randomId } from "@/lib/request-id";
import { type FlowDeps, runPasskeyRequest } from "../flow";
import type { PageOp } from "../page-messages";
import { FRAME_PORT, type FramePromptMessage } from "./messages";

type Port = ReturnType<typeof browser.runtime.connect>;
type Source = NonNullable<ReturnType<typeof embeddedSender>>;
interface Dependencies {
  extensionId: string;
  client: Pick<NativeClient, "request">;
  sendTop: (tab: number, message: FramePromptMessage) => Promise<unknown>;
  unlocks: EventTarget;
}

/** One port belongs to the requesting document and dies on navigation or page cancellation. */
class FrameCeremony {
  readonly #controller = new AbortController();
  readonly #ticket = randomId();
  #verify: ((live: boolean) => void) | null = null;
  #started = false;
  #port: Port;
  #source: Source;
  #deps: Dependencies;

  constructor(port: Port, source: Source, deps: Dependencies) {
    this.#port = port;
    this.#source = source;
    this.#deps = deps;
    port.onDisconnect.addListener(() => {
      this.#controller.abort();
      this.#verify?.(false);
      this.#closePrompt();
    });
    port.onMessage.addListener((msg) => {
      if (msg?.type === "verified") {
        this.#verify?.(msg.valid === true);
        return;
      }
      if (this.#started || msg?.type !== "start") return;
      this.#started = true;
      const options = webAuthnOptions(msg.options);
      if (!options || (msg.op !== "get" && msg.op !== "create") || typeof msg.cross !== "boolean") {
        port.disconnect();
        return;
      }
      void this.#run(msg.op, options, msg.cross);
    });
  }

  #closePrompt(): void {
    void this.#deps
      .sendTop(this.#source.tabId, { type: "frame-passkey-close", ticket: this.#ticket })
      .catch(() => {});
  }

  #live(): Promise<boolean> {
    if (this.#controller.signal.aborted) return Promise.resolve(false);
    return new Promise((resolve) => {
      const finish = (live: boolean) => {
        this.#verify = null;
        clearTimeout(timer);
        resolve(live);
      };
      const timer = setTimeout(() => finish(false), 3000);
      this.#verify = finish;
      try {
        this.#port.postMessage({ type: "verify" });
      } catch {
        finish(false);
      }
    });
  }

  async #run(op: PageOp, options: Record<string, unknown>, cross: boolean): Promise<void> {
    const { url, topOrigin, tabId } = this.#source;
    const origin = new URL(url);
    // An interposed cross-origin ancestor also makes an otherwise same-origin leaf cross-origin.
    const top = cross || origin.origin !== topOrigin ? topOrigin : undefined;
    const signal = this.#controller.signal;
    const deps: FlowDeps = {
      host: origin.hostname,
      call: (method, params) => this.#call(method, params, top),
      prompt: {
        ask: async (view) => {
          if (signal.aborted) return CANCEL;
          const choice = await this.#deps.sendTop(tabId, {
            type: "frame-passkey-prompt",
            ticket: this.#ticket,
            origin: origin.origin,
            topOrigin,
            view,
          });
          return !signal.aborted && typeof choice === "string" ? choice : CANCEL;
        },
        close: () => this.#closePrompt(),
      },
      waitUnlocked: () =>
        new Promise((resolve) =>
          this.#deps.unlocks.addEventListener("unlocked", () => resolve(), { once: true, signal }),
        ),
    };
    const outcome = await runPasskeyRequest(deps, op, options).catch(() => ({
      kind: "fallback" as const,
    }));
    if (!signal.aborted) {
      try {
        this.#port.postMessage({ type: "outcome", outcome });
      } catch {
        /* document left */
      }
    }
  }

  async #call<M extends Method>(
    method: M,
    params: Omit<Params<M>, "url"> | undefined,
    top?: string,
  ) {
    const client = this.#deps.client;
    try {
      if (this.#controller.signal.aborted)
        return { ok: false as const, error: "forbidden" as const };
      const url = this.#source.url;
      let result: unknown;
      if (method === "suggest") result = await client.request("suggest", { url });
      else if (method === "passkey_list") {
        const p = params as Omit<Params<"passkey_list">, "url">;
        result = await client.request("passkey_list", { rp_id: p.rp_id, url });
      } else {
        if (!(await this.#live())) return { ok: false as const, error: "forbidden" as const };
        if (method === "passkey_get") {
          const p = params as Omit<Params<"passkey_get">, "url">;
          result = top
            ? await client.request("passkey_frame_get", { ...p, url, top_origin: top })
            : await client.request("passkey_get", { ...p, url });
        } else if (method === "passkey_create") {
          const p = params as Omit<Params<"passkey_create">, "url">;
          result = top
            ? await client.request("passkey_frame_create", { ...p, url, top_origin: top })
            : await client.request("passkey_create", { ...p, url });
        } else if (method === "open_app") result = await client.request("open_app", {});
        else return { ok: false as const, error: "forbidden" as const };
      }
      return { ok: true as const, result: result as Result<M> };
    } catch (error) {
      return {
        ok: false as const,
        error: error instanceof BridgeError ? error.code : ("internal" as const),
      };
    }
  }
}

export function acceptFrameCeremony(port: Port, deps: Dependencies): void {
  if (port.name !== FRAME_PORT) return;
  const source = port.sender && embeddedSender(port.sender, deps.extensionId);
  if (!source) {
    port.disconnect();
    return;
  }
  new FrameCeremony(port, source, deps);
}
