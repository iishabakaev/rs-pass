import { BridgeError, type NativeClient } from "@/lib/bridge/native-client";
import { embeddedSender, type SenderInfo } from "@/lib/bridge/sender-policy";
import { loginEntries, UNLOCK_KEY } from "../menu-entries";
import {
  type FrameChoice,
  type FrameConfirm,
  type FrameReady,
  type FrameReply,
  isFrameChoice,
} from "./messages";

interface FrameDeps {
  extensionId: string;
  currentPage: (tabId: number) => Promise<string | undefined>;
  client: Pick<NativeClient, "request">;
  send: (tab: number, frame: number, message: FrameConfirm | FrameReady) => Promise<unknown>;
}

type Source = NonNullable<ReturnType<typeof embeddedSender>>;

async function reply(frame: Source, message: FrameChoice, deps: FrameDeps): Promise<FrameReply> {
  const page = await deps.currentPage(frame.tabId);
  if (!page) return null;
  const result = await deps.client
    .request("suggest", { url: frame.url })
    .catch((error: unknown) => {
      if (error instanceof BridgeError && error.code === "locked")
        return { unlocked: false, items: [] };
      throw error;
    });
  const entries = loginEntries(result, message.role, true);
  if (message.type === "frame-inline-list") return { entries };
  // Recheck URL rules, the lock state and the actual item title before prompting the parent.
  const entry = entries.find((row) => row.key === message.id);
  if (!entry) return null;
  const unlock = entry.key === UNLOCK_KEY || entry.requiresUnlock === true;
  const approved = await deps.send(frame.tabId, 0, {
    type: "frame-inline-confirm",
    origin: new URL(frame.url).origin,
    topOrigin: frame.topOrigin,
    title: entry.title,
    unlock,
  });
  if (approved !== true || page !== (await deps.currentPage(frame.tabId))) return null;
  const ready = await deps.send(frame.tabId, frame.frameId, {
    type: "frame-inline-ready",
    ticket: message.ticket,
    url: frame.url,
  });
  if (ready !== true) return null;
  if (unlock) {
    await deps.client.request("open_app", {});
    return null;
  }
  const row = result.items.find((s) => s.id === entry.key);
  const credentials = await deps.client.request("fill", {
    url: frame.url,
    id: entry.key,
    ...(row?.vault && row.revision && { vault: row.vault, revision: row.revision }),
  });
  return page === (await deps.currentPage(frame.tabId)) ? { credentials } : null;
}

export function handleFrameInline(
  message: unknown,
  sender: SenderInfo,
  deps: FrameDeps,
): Promise<FrameReply> | undefined {
  if (!isFrameChoice(message)) return undefined;
  const frame = embeddedSender(sender, deps.extensionId);
  return frame ? reply(frame, message, deps).catch(() => null) : Promise.resolve(null);
}
