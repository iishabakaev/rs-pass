import { defineContentScript } from "wxt/utils/define-content-script";
import { startAutofill } from "@/features/autofill/content-autofill";
import { startFrameConfirm } from "@/features/autofill/frame-inline/confirm";
import { generateInto } from "@/features/generate/content-generate";
import { startPasskeys } from "@/features/passkey/content-passkeys";
import { startFramePasskeyPrompt } from "@/features/passkey/frame/prompt";
import { startSaveLogin } from "@/features/save-login/content-save";
import { activateLocale } from "@/lib/i18n";
import { IOS_SAFARI } from "@/lib/ios-safari";

export default defineContentScript({
  matches: ["http://*/*", "https://*/*"],
  allFrames: false,
  runAt: "document_start",
  main() {
    activateLocale();
    const conditional = IOS_SAFARI ? undefined : startPasskeys(window);
    if (!IOS_SAFARI) startFramePasskeyPrompt(document);
    const startForms = () => {
      startAutofill(document, generateInto, conditional);
      startSaveLogin(document);
      startFrameConfirm(document);
    };
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", startForms, { once: true });
    } else startForms();
  },
});
