import type { Credentials } from "@/lib/bridge/protocol";
import type { FieldRole } from "@/lib/forms/detect";
import type { MenuEntry } from "@/lib/inline-menu/inline-menu";
import { isRequestId } from "@/lib/request-id";

export type FrameChoice =
  | { type: "frame-inline-list"; role: FieldRole }
  | { type: "frame-inline-choose"; id: string; ticket: string; role: FieldRole };

export interface FrameConfirm {
  type: "frame-inline-confirm";
  origin: string;
  topOrigin: string;
  title: string;
  unlock: boolean;
}

export interface FrameReady {
  type: "frame-inline-ready";
  ticket: string;
  url: string;
}

export type FrameReply = { entries: MenuEntry[] } | { credentials: Credentials } | null;

export function isFrameChoice(message: unknown): message is FrameChoice {
  if (
    !message ||
    typeof message !== "object" ||
    !("type" in message) ||
    !("role" in message) ||
    !["username", "password", "totp"].includes(String(message.role))
  )
    return false;
  if (message.type === "frame-inline-list") return true;
  return (
    message.type === "frame-inline-choose" &&
    "id" in message &&
    typeof message.id === "string" &&
    message.id.length > 0 &&
    message.id.length <= 2048 &&
    "ticket" in message &&
    isRequestId(message.ticket)
  );
}
