import { browser } from "wxt/browser";
import type { NativePort } from "./native-client";

const HOST_NAME = "dev.rs_pass.bridge";

/** Chrome reports the disconnect reason in `runtime.lastError`, Firefox in `port.error`. */
function disconnectReason(port: unknown): string | undefined {
  const firefox = (port as { error?: { message?: unknown } } | undefined)?.error?.message;
  if (typeof firefox === "string") return firefox;
  return browser.runtime.lastError?.message;
}

export function connectHost(): NativePort {
  if (import.meta.env.SAFARI) return safariPort();
  const port = browser.runtime.connectNative(HOST_NAME);
  return {
    post: (msg) => port.postMessage(msg),
    close: () => port.disconnect(),
    onMessage: (cb) => port.onMessage.addListener(cb),
    onDisconnect: (cb) => port.onDisconnect.addListener((p) => cb(disconnectReason(p))),
  };
}

/**
 * Safari: each request is one native message to the app extension, which starts the host for
 * it (docs/tech/browser-extension.md § Safari). No desktop events; the port never drops.
 */
export function safariPort(send = sendSafari): NativePort {
  let deliver: (msg: unknown) => void = () => {};
  return {
    post: (msg) => {
      send(msg).then(
        (reply) => deliver(reply),
        () => {
          const id = (msg as { id?: unknown }).id;
          if (typeof id === "number") deliver({ id, error: { code: "desktop_not_running" } });
        },
      );
    },
    close: () => {},
    onMessage: (cb) => {
      deliver = cb;
    },
    onDisconnect: () => {},
  };
}

const sendSafari = (msg: unknown): Promise<unknown> =>
  browser.runtime.sendNativeMessage(HOST_NAME, msg as object);
