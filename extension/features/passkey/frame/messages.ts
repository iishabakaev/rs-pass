import type { PromptView } from "@/lib/prompt";

export const FRAME_PORT = "rs-pass-embedded-passkey";
export interface FramePasskeyPrompt {
  type: "frame-passkey-prompt";
  ticket: string;
  origin: string;
  topOrigin: string;
  view: PromptView;
}
export type FramePromptMessage =
  | FramePasskeyPrompt
  | { type: "frame-passkey-close"; ticket: string };
