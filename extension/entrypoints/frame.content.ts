import { defineContentScript } from "wxt/utils/define-content-script";
import { startFrameFill } from "@/features/autofill/content-frame";
import { startFrameInline } from "@/features/autofill/frame-inline/field";
import { startEmbeddedPasskeys } from "@/features/passkey/frame/content";
import { watchLoginSubmissions } from "@/features/save-login/content-save";
import { activateLocale } from "@/lib/i18n";
import { IOS_SAFARI } from "@/lib/ios-safari";

/** Embedded frames; the top frame has `content.ts`. */
export default defineContentScript({
  matches: ["http://*/*", "https://*/*"],
  allFrames: true,
  runAt: "document_start",
  main() {
    if (window === window.top) return;
    activateLocale();
    const conditional = IOS_SAFARI ? undefined : startEmbeddedPasskeys(window);
    const startForms = () => {
      startFrameFill(document);
      if (window.origin !== "null" && window.origin === location.origin) {
        watchLoginSubmissions(document);
        startFrameInline(document, conditional);
      }
    };
    if (document.readyState === "loading")
      document.addEventListener("DOMContentLoaded", startForms, { once: true });
    else startForms();
  },
});
