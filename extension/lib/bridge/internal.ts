/** Messages between background, popup and content script (runtime messaging). */
import type { CopyField, Credentials, DesktopEvent, ErrorCode, Method } from "./protocol";

/** Popup only; diagnostic reads and clears stay local, including while unpaired. */
export interface DiagnosticMessage {
  type: "diagnostics";
  action: "read" | "clear";
}

/** One field of a login: what the context menu fills on its own. */
export type FillField = CopyField;

/** popup/content → background. The background fills in `url` itself; callers never send it. */
export interface BridgeCall {
  type: "bridge";
  method: Method;
  params?: Record<string, unknown>;
}

/** Popup `fill` gets `{filled}`; credentials go to the tab, never to the popup. */
export interface PopupFillResult {
  filled: boolean;
  choices?: { ticket: string; site: string; top: string }[];
}

/** A form ticket belongs to one isolated document, field group, URL and action. */
export type FillProbe =
  | { type: "fill-page"; url: string }
  | { type: "fill-prepare"; url: string; role?: FillField; id?: string }
  | { type: "fill-ready"; url: string; role?: FillField; id?: string; ticket: string };

export const isFillProbe = (m: unknown): m is FillProbe =>
  typed(m, "fill-page") || typed(m, "fill-prepare") || typed(m, "fill-ready");

export type InternalResponse<T = unknown> =
  | { ok: true; result: T }
  | { ok: false; error: ErrorCode };

/** background → popup and content scripts. */
export interface DesktopEventMessage {
  type: "desktop-event";
  event: DesktopEvent | "not_paired";
}

/** background → all frames of a tab before a popup or shortcut fill: frames with a login form claim. */
export interface LocateLoginMessage {
  type: "locate-login";
  nonce: string;
}

/** frame → background: "this frame has a login form"; frame and URL come from the sender. */
export interface LoginFrameClaim {
  type: "login-frame";
  nonce: string;
}

/** background → content script of one frame of the tab after a popup, shortcut or menu fill. */
export interface TabFillMessage {
  type: "fill";
  ticket?: string;
  id?: string;
  /** Complete URL the desktop matched. */
  url: string;
  credentials: Credentials;
  /** AI fill: refuse navigation anywhere beyond the complete native-approved URL. */
  exactUrl?: true;
  /** One field only (context menu): into the focused field, else the detected one. */
  role?: FillField;
}

/** Reply to {@link TabFillMessage}. `totpWanted`: a password went in and no code field exists. */
export interface TabFillReply {
  filled: boolean;
  totpWanted: boolean;
}

/** background → content script: show the inline menu on the focused field (shortcut, menu). */
export interface OpenMenuMessage {
  type: "open-menu";
  role?: FillField;
  ticket: string;
  url: string;
}

/** background → content script: generate a password into the new password fields. */
export interface GenerateFillMessage {
  type: "generate-fill";
}

export const isDesktopEventMessage = (m: unknown): m is DesktopEventMessage =>
  typeof m === "object" && m !== null && (m as { type?: unknown }).type === "desktop-event";

const typed = (m: unknown, type: string) =>
  typeof m === "object" && m !== null && (m as { type?: unknown }).type === type;

export const isTabFillMessage = (m: unknown): m is TabFillMessage => typed(m, "fill");
export const isOpenMenuMessage = (m: unknown): m is OpenMenuMessage => typed(m, "open-menu");
export const isLocateLoginMessage = (m: unknown): m is LocateLoginMessage =>
  typed(m, "locate-login") && typeof (m as { nonce?: unknown }).nonce === "string";
export const isLoginFrameClaim = (m: unknown): m is LoginFrameClaim =>
  typed(m, "login-frame") && typeof (m as { nonce?: unknown }).nonce === "string";
export const isGenerateFillMessage = (m: unknown): m is GenerateFillMessage =>
  typed(m, "generate-fill");
