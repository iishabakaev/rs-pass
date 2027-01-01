import { browser } from "wxt/browser";
import {
  isFillProbe,
  isLocateLoginMessage,
  isTabFillMessage,
  type LocateLoginMessage,
  type LoginFrameClaim,
} from "@/lib/bridge/internal";
import { findFillTarget } from "@/lib/forms/detect";
import { fillFromBackground, probeFill } from "./background-fill";

/** Answers a frame search of the background when this document has a login form. */
export function claimIfLogin(doc: Document, msg: LocateLoginMessage): void {
  if (!findFillTarget(doc)) return;
  const claim: LoginFrameClaim = { type: "login-frame", nonce: msg.nonce };
  browser.runtime.sendMessage(claim).catch(() => {
    // background restarted: the search it ran is gone
  });
}

/**
 * Embedded frames: fills from the popup, shortcut, context menu and native-approved AI requests. The inline chooser is handled separately and requires confirmation in the top document.
 */
export function startFrameFill(doc: Document): void {
  browser.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (sender.id !== browser.runtime.id || sender.tab) return undefined;
    if (isFillProbe(msg)) sendResponse(probeFill(doc, msg));
    else if (isLocateLoginMessage(msg)) claimIfLogin(doc, msg);
    else if (isTabFillMessage(msg)) sendResponse(fillFromBackground(doc, msg));
    return undefined;
  });
}
