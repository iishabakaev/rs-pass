import { t } from "@lingui/core/macro";
import { browser } from "wxt/browser";
import { PagePrompt } from "@/lib/prompt";
import type { FrameConfirm } from "./messages";

/** An embedding site can obscure its child. Confirm secret use outside the frame. */
export function startFrameConfirm(doc: Document): void {
  const prompt = new PagePrompt(doc, "rs-pass-frame-confirm");
  browser.runtime.onMessage.addListener((raw, sender, respond) => {
    if (sender.id !== browser.runtime.id || sender.tab || raw?.type !== "frame-inline-confirm")
      return undefined;
    const message = raw as FrameConfirm;
    if (doc.defaultView?.origin !== message.topOrigin || !doc.hasFocus()) {
      respond(false);
      return undefined;
    }
    const title = message.unlock
      ? t`Open rs-pass for ${message.origin}?`
      : t`Fill “${message.title}” on ${message.origin}?`;
    void prompt
      .ask({
        title,
        note: t`This form is embedded in ${message.topOrigin}.`,
        actions: [
          { key: "deny", label: t`Cancel`, primary: true },
          { key: "allow", label: message.unlock ? t`Open rs-pass` : t`Fill login` },
        ],
      })
      .then((answer) => respond(answer === "allow"));
    return true;
  });
}
