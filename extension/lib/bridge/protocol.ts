/** Native messaging protocol v2; contract: docs/tech/browser-extension.md. */

import type { DiagnosticSnapshot } from "../diagnostics";

type MatchKind = "exact" | "host" | "domain" | "regex";

export type BrowserFillStatus = "filled" | "not_filled" | "unknown";

/** Secret-free request received only on the native background connection. */
export interface AgentFillEvent {
  ticket: string;
  url: string;
  frame?: { id: number; url: string };
}

export type CustomHotpSource = { id: string } | { label: string };

export interface Suggestion {
  /** Popup-only document binding added by the background. */
  page?: string;
  vault?: string;
  revision?: string;
  id: string;
  title: string;
  username: string | null;
  kind: string;
  has_password: boolean;
  has_totp: boolean;
  /** Explicit consumption is available; omitted by older desktops and while locked/read-only. */
  has_hotp?: boolean;
  /** Unambiguous custom HOTP selectors; values remain on the desktop. */
  custom_hotps?: { label: string; source: CustomHotpSource }[];
  match: MatchKind | null;
}

export type CopyField = "username" | "password" | "totp";

export interface Credentials {
  username: string | null;
  password: string | null;
  totp: string | null;
}

/** A login holding a passkey; `credential_id` is base64url, as the WebAuthn JSON `id`. */
export interface PasskeyAccount {
  id: string;
  credential_id: string;
  user_name: string;
  user_display_name: string | null;
}

/** Writable vault a new login can go to. */
export interface VaultChoice {
  id: string;
  name: string;
  personal: boolean;
}

/**
 * `login_check`: offer to save (new), update (changed password), add the site to the login of
 * another site holding this username and password (`add_site`), or stay quiet.
 */
export interface LoginCheck {
  vault_id?: string | null;
  revision?: string | null;
  action: "save" | "update" | "add_site" | "none";
  item_id: string | null;
  title: string | null;
  vaults: VaultChoice[];
}

/** `sync`: totals over every vault of the account. */
export interface SyncSummary {
  /** Vaults that sync (folder, server or direct); 0 = nothing set up. */
  attached: number;
  pushed: number;
  pulled: number;
  conflicts: number;
  failed: number;
  transport_errors?: number;
  device_errors?: number;
}

/** WebAuthn L3 JSON (options in, `RegistrationResponseJSON` / `AuthenticationResponseJSON` out). */
export type WebAuthnJson = Record<string, unknown>;

/** Params and results per native method. Only iOS Safari sends the `authenticate` flag. */
export interface Methods {
  status: {
    params: Record<string, never>;
    result: { version: number; paired: boolean; unlocked: boolean };
  };
  pair: { params: { code: string }; result: { paired: boolean } };
  suggest: {
    params: { url: string; authenticate?: true };
    result: { unlocked: boolean; items: Suggestion[] };
  };
  search: { params: { query: string; url?: string }; result: { items: Suggestion[] } };
  fill: {
    params: { id: string; url: string; add_site?: boolean; revision?: string; vault?: string };
    result: Credentials;
  };
  copy: { params: { id: string; field: CopyField }; result: null };
  /** Popup only: commit the next HOTP counter, then copy on the desktop. Never retried. */
  consume_hotp: { params: { id: string }; result: null };
  /** Separate method so older desktops cannot consume a built-in field instead. */
  consume_custom_hotp: { params: { id: string; source: CustomHotpSource }; result: null };
  open_app: { params: Record<string, never>; result: null };
  /** Popup only: the desktop syncs every attached vault now. */
  sync: { params: Record<string, never>; result: SyncSummary };
  /**
   * New password by the desktop generator defaults. `copy`: the desktop copies it (concealed,
   * auto-cleared) and answers `null`.
   */
  generate: { params: { copy?: boolean }; result: { password: string } | null };
  passkey_list: { params: { rp_id: string; url: string }; result: { items: PasskeyAccount[] } };
  passkey_create: {
    params: { options: WebAuthnJson; item_id?: string; url: string };
    result: { credential: WebAuthnJson };
  };
  passkey_get: {
    params: { options: WebAuthnJson; credential_id: string; url: string };
    result: { credential: WebAuthnJson };
  };
  passkey_frame_create: {
    params: Methods["passkey_create"]["params"] & { top_origin: string };
    result: Methods["passkey_create"]["result"];
  };
  passkey_frame_get: {
    params: Methods["passkey_get"]["params"] & { top_origin: string };
    result: Methods["passkey_get"]["result"];
  };
  login_check: {
    params: { username: string; password: string; url: string; authenticate?: true };
    result: LoginCheck;
  };
  login_save: {
    params: {
      username: string;
      password: string;
      vault?: string;
      item_id?: string;
      revision?: string;
      save_new?: true;
      url: string;
      add_site?: boolean;
    };
    result: { id: string };
  };
  /** Background only: one-shot native-approved AI fill; never reachable through page messages. */
  browser_fill_claim: { params: AgentFillEvent; result: Credentials };
  browser_fill_done: { params: { ticket: string; status: BrowserFillStatus }; result: null };
  safari_fill_poll: { params: { url: string }; result: unknown };
  safari_fill_claim: { params: AgentFillEvent & { attempt: string }; result: Credentials };
  safari_fill_done: {
    params: { ticket: string; attempt: string; status: BrowserFillStatus };
    result: null;
  };
  /** Background only: latest safe diagnostic snapshot of this paired installation. */
  diagnostics_push: { params: DiagnosticSnapshot; result: null };
}

export type Method = keyof Methods;
export type Params<M extends Method> = Methods[M]["params"];
export type Result<M extends Method> = Methods[M]["result"];

export const METHODS: readonly Method[] = [
  "status",
  "pair",
  "suggest",
  "search",
  "fill",
  "copy",
  "consume_hotp",
  "consume_custom_hotp",
  "open_app",
  "sync",
  "generate",
  "passkey_list",
  "passkey_create",
  "passkey_get",
  "passkey_frame_create",
  "passkey_frame_get",
  "login_check",
  "login_save",
  "diagnostics_push",
  "browser_fill_claim",
  "browser_fill_done",
  "safari_fill_poll",
  "safari_fill_claim",
  "safari_fill_done",
];

const DESKTOP_ERRORS = [
  "not_paired",
  "pairing_denied",
  "locked",
  "not_found",
  "url_mismatch",
  "invalid_request",
  "desktop_not_running",
  "reauth_required",
  "passkey_exists",
  "read_only",
  "denied",
  "agents_off",
  "vault_not_allowed",
  "ambiguous",
  "internal",
] as const;

type DesktopErrorCode = (typeof DESKTOP_ERRORS)[number];

const isDesktopError = (v: unknown): v is DesktopErrorCode =>
  (DESKTOP_ERRORS as readonly unknown[]).includes(v);

/**
 * Extension-local codes, never sent by the host: `host_missing` (native host manifest not
 * installed), `timeout`, `no_tab` (no fillable tab / no content script), `forbidden` (caller
 * may not use the method).
 */
const LOCAL_ERRORS = ["host_missing", "timeout", "no_tab", "forbidden"] as const;
type LocalErrorCode = (typeof LOCAL_ERRORS)[number];

export type ErrorCode = DesktopErrorCode | LocalErrorCode;

export const isErrorCode = (value: unknown): value is ErrorCode =>
  isDesktopError(value) || (LOCAL_ERRORS as readonly unknown[]).includes(value);

export type DesktopEvent = "locked" | "unlocked";

type NativeInbound =
  | { kind: "response"; id: number; result: unknown }
  | { kind: "error"; id: number; code: ErrorCode }
  | { kind: "event"; event: DesktopEvent }
  | { kind: "agent_fill"; request: AgentFillEvent };

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null;

function validFillUrl(text: unknown): text is string {
  if (
    typeof text !== "string" ||
    new TextEncoder().encode(text).length > 2048 ||
    [...text].some((c) => {
      const point = c.codePointAt(0) ?? 0;
      return (
        point <= 32 ||
        point === 127 ||
        /[\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb\u{e0000}-\u{e007f}]/u.test(
          c,
        )
      );
    })
  )
    return false;
  try {
    const url = new URL(text);
    return (
      ["https:", "http:"].includes(url.protocol) &&
      !url.username &&
      !url.password &&
      url.href === text
    );
  } catch {
    return false;
  }
}

export function agentFillEvent(msg: Record<string, unknown>): AgentFillEvent | null {
  if (
    typeof msg.ticket !== "string" ||
    !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(msg.ticket) ||
    !validFillUrl(msg.url)
  )
    return null;
  const request: AgentFillEvent = { ticket: msg.ticket, url: msg.url };
  if (msg.frame !== undefined) {
    if (
      !isObject(msg.frame) ||
      !Number.isInteger(msg.frame.id) ||
      typeof msg.frame.id !== "number" ||
      msg.frame.id < 1 ||
      msg.frame.id > 2147483647 ||
      !validFillUrl(msg.frame.url)
    )
      return null;
    request.frame = { id: msg.frame.id, url: msg.frame.url };
  }
  return request;
}

/** Parses a host → extension frame; `null` for anything malformed. */
export function parseInbound(msg: unknown): NativeInbound | null {
  if (!isObject(msg)) return null;
  if (msg.event === "locked" || msg.event === "unlocked")
    return { kind: "event", event: msg.event };
  if (msg.event === "agent_fill") {
    const request = agentFillEvent(msg);
    return request ? { kind: "agent_fill", request } : null;
  }
  if (typeof msg.id !== "number") return null;
  if (isObject(msg.error)) {
    const code = isDesktopError(msg.error.code) ? msg.error.code : "internal";
    return { kind: "error", id: msg.id, code };
  }
  if ("result" in msg) return { kind: "response", id: msg.id, result: msg.result };
  return null;
}
