import { BridgeError } from "@/lib/bridge/native-client";
import { embeddedSender, identifyCaller, type SenderInfo } from "@/lib/bridge/sender-policy";
import { IOS_SAFARI } from "@/lib/ios-safari";
import { isLoginSubmitted, isSavePromptAnswer, isSavePromptQuery } from "./messages";
import type { PendingSaves } from "./pending";

/**
 * Frame submissions and top-level prompt queries or answers. The source URL comes from
 * the sender, never from the message. `undefined`: not a save-login message.
 */
export function handleSaveMessage(
  msg: unknown,
  sender: SenderInfo,
  ids: { extensionId: string; origin: string },
  pending: PendingSaves,
): Promise<unknown> | undefined {
  const known = isLoginSubmitted(msg) || isSavePromptQuery(msg) || isSavePromptAnswer(msg);
  if (!known) return undefined;
  if (isLoginSubmitted(msg)) {
    const frame = embeddedSender(sender, ids.extensionId);
    if (frame)
      return pending
        .submitted(frame.tabId, frame.url, msg.username, msg.password, frame.topOrigin)
        .then(() => null);
  }
  const caller = identifyCaller(sender, ids.extensionId, ids.origin);
  if (caller?.kind !== "content") return Promise.resolve(null);
  if (isLoginSubmitted(msg)) {
    return pending.submitted(caller.tabId, caller.url, msg.username, msg.password).then(() => null);
  }
  if (isSavePromptQuery(msg)) return Promise.resolve(pending.info(caller.tabId, caller.url));
  return pending
    .answer(caller.tabId, msg.submission, msg.answer, msg.vault, caller.url)
    .catch((error: unknown) =>
      IOS_SAFARI ? { error: error instanceof BridgeError ? error.code : "internal" } : false,
    );
}
