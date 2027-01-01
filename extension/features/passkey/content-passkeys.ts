import { browser } from "wxt/browser";
import { callBridge } from "@/lib/bridge/call";
import { isDesktopEventMessage } from "@/lib/bridge/internal";
import { PagePrompt } from "@/lib/prompt";
import type { ConditionalPasskeys } from "./conditional";
import { PasskeyRequests } from "./passkey-requests";
import { PASSKEY_TAG } from "./prompt-views";

/** Isolated-world side of passkeys: channel, prompt, bridge calls, unlock events. */
export function startPasskeys(win: Window): ConditionalPasskeys {
  const unlockWaiters = new Set<() => void>();
  browser.runtime.onMessage.addListener((msg, sender) => {
    if (sender.id !== browser.runtime.id || sender.tab) return undefined;
    if (isDesktopEventMessage(msg) && msg.event === "unlocked") {
      for (const resolve of unlockWaiters) resolve();
      unlockWaiters.clear();
    }
    return undefined;
  });
  return new PasskeyRequests(win, {
    call: callBridge,
    prompt: new PagePrompt(win.document, PASSKEY_TAG),
    host: win.location.hostname,
    waitUnlocked: () => new Promise((resolve) => unlockWaiters.add(resolve)),
  }).conditional;
}
