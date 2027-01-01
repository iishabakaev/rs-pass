import { t } from "@lingui/core/macro";
import { browser } from "wxt/browser";
import { CANCEL, PagePrompt } from "@/lib/prompt";
import type { FramePromptMessage } from "./messages";

/** Only the background may ask the embedding document for a passkey decision. */
export function startFramePasskeyPrompt(doc: Document): void {
  const prompt = new PagePrompt(doc, "rs-pass-frame-passkey");
  let showing: string | null = null;
  browser.runtime.onMessage.addListener((raw, sender, respond) => {
    if (sender.id !== browser.runtime.id || sender.tab) return undefined;
    const msg = raw as FramePromptMessage | null;
    if (msg?.type === "frame-passkey-close" && msg.ticket === showing) {
      showing = null;
      prompt.close();
    }
    if (msg?.type !== "frame-passkey-prompt") return undefined;
    if (!doc.hasFocus() || doc.defaultView?.origin !== msg.topOrigin) {
      respond(CANCEL);
      return undefined;
    }
    showing = msg.ticket;
    const origin = t`Form on ${msg.origin} embedded in ${msg.topOrigin}`;
    const note = [origin, msg.view.note].filter(Boolean).join(" · ");
    void prompt.ask({ ...msg.view, note, initialFocus: "close" }).then((choice) => {
      respond(choice);
    });
    return true;
  });
}
