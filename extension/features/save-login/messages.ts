/** Runtime messages of the save-login prompt (content ↔ background). Passwords go only to the
 * background, never back to a page. */
import type { VaultChoice } from "@/lib/bridge/protocol";

/** content → background: a form with a password was submitted. */
export interface LoginSubmitted {
  type: "login-submitted";
  username: string;
  password: string;
}

/** content → background: anything to ask on this tab? Reply: `SavePromptInfo | null`. */
export interface SavePromptQuery {
  type: "save-prompt-query";
}

/** `save-new`: a new login although `add_site` found one holding this password. */
export type SaveAnswer = "save" | "save-new" | "never" | "dismiss" | "open-app" | "recheck";

/** content → background: the user's choice; `vault` for a new login, including "save-new". */
export interface SavePromptAnswer {
  type: "save-prompt-answer";
  submission: string;
  answer: SaveAnswer;
  vault?: string;
}

/** background → content: a prompt is ready (query it). */
export interface SavePromptReady {
  type: "save-prompt-ready";
}

/** What the prompt shows; no password. `locked`: the desktop must unlock first. */
export interface SavePromptInfo {
  submission: string;
  manualUrl?: true;
  frame?: { origin: string; topOrigin: string };
  action: "save" | "update" | "add_site" | "locked" | "warning";
  host: string;
  username: string;
  title: string | null;
  vaults: VaultChoice[];
}

type Typed = { type?: unknown };
const typed = (m: unknown, type: string): boolean =>
  typeof m === "object" && m !== null && (m as Typed).type === type;

export const isLoginSubmitted = (m: unknown): m is LoginSubmitted =>
  typed(m, "login-submitted") &&
  typeof (m as LoginSubmitted).username === "string" &&
  typeof (m as LoginSubmitted).password === "string" &&
  (m as LoginSubmitted).password.length > 0 &&
  (m as LoginSubmitted).password.length <= 4096 &&
  (m as LoginSubmitted).username.length <= 1024;

export const isSavePromptQuery = (m: unknown): m is SavePromptQuery =>
  typed(m, "save-prompt-query");

const ANSWERS: readonly SaveAnswer[] = [
  "save",
  "save-new",
  "never",
  "dismiss",
  "open-app",
  "recheck",
];
export const isSavePromptAnswer = (m: unknown): m is SavePromptAnswer =>
  typed(m, "save-prompt-answer") &&
  typeof (m as SavePromptAnswer).submission === "string" &&
  (m as SavePromptAnswer).submission.length === 36 &&
  ANSWERS.includes((m as SavePromptAnswer).answer) &&
  ["undefined", "string"].includes(typeof (m as SavePromptAnswer).vault);

export const isSavePromptReady = (m: unknown): m is SavePromptReady =>
  typed(m, "save-prompt-ready");
