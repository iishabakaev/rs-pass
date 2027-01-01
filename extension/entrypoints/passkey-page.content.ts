import { defineContentScript } from "wxt/utils/define-content-script";
import { installPasskeyHook } from "@/features/passkey/page-hook";
import { PageTransport } from "@/features/passkey/page-transport";

/** Page-world half of passkeys: wraps `navigator.credentials`. No extension APIs here. */
export default defineContentScript({
  matches: ["http://*/*", "https://*/*"],
  allFrames: true,
  runAt: "document_start",
  world: "MAIN",
  main() {
    if (!window.isSecureContext || !navigator.credentials) return;
    installPasskeyHook(window, new PageTransport(window));
  },
});
