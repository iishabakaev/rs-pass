import { IOS_SAFARI } from "../ios-safari";
import type { BridgeCall } from "./internal";
import { type CopyField, METHODS, type Method } from "./protocol";

/** Subset of `runtime.MessageSender` the policy reads. */
export interface SenderInfo {
  id?: string;
  url?: string;
  frameId?: number;
  origin?: string;
  tab?: { id?: number; url?: string };
}

export type Caller = { kind: "popup" } | { kind: "content"; tabId: number; url: string };

/**
 * Which URL the background injects into params: the sender tab's, the active tab's (required, or
 * only when there is one), or none.
 */
type UrlSource = "sender" | "active-tab" | "active-tab-if-any" | null;

export interface Authorized {
  method: Method;
  params: Record<string, unknown>;
  url: UrlSource;
  /** Internal bindings are never forwarded to native messaging. */
  page?: string;
  ticket?: string;
  role?: CopyField;
}

const CONTENT_METHODS: readonly Method[] = [
  "suggest",
  "fill",
  "open_app",
  "generate",
  "passkey_list",
  "passkey_create",
  "passkey_get",
];
/** Methods that get the page URL injected by the background. */
const URL_METHODS: readonly Method[] = [
  "suggest",
  "fill",
  "passkey_list",
  "passkey_create",
  "passkey_get",
];
/** Upper bound for WebAuthn options JSON (UTF-8 bytes). */
export const MAX_OPTIONS_BYTES = 64 * 1024;
const COPY_FIELDS: readonly CopyField[] = ["username", "password", "totp"];

export const isWebUrl = (url: string | undefined): url is string =>
  !!url && /^https?:\/\//i.test(url);

/**
 * Popup = any page of this extension (toolbar popup, or `popup.html` opened in a tab);
 * content script = top frame of a web tab. Web pages can never have the extension origin.
 */
export function identifyCaller(
  sender: SenderInfo,
  extensionId: string,
  origin: string,
): Caller | null {
  if (sender.id !== extensionId) return null;
  if (sender.url?.startsWith(origin)) return { kind: "popup" };
  if (!sender.tab) return null;
  const url = sender.url ?? sender.tab.url;
  if (sender.frameId !== 0 || typeof sender.tab.id !== "number" || !isWebUrl(url)) return null;
  return { kind: "content", tabId: sender.tab.id, url };
}

export function webOrigin(url?: string): string | null {
  if (!isWebUrl(url)) return null;
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

/** Browser-owned URLs for an embedded web document. Sandboxed opaque origins cannot submit logins. */
export function embeddedSender(sender: SenderInfo, extensionId: string) {
  if (
    sender.id !== extensionId ||
    typeof sender.frameId !== "number" ||
    !Number.isSafeInteger(sender.frameId) ||
    sender.frameId <= 0 ||
    typeof sender.tab?.id !== "number" ||
    !sender.url
  )
    return null;
  const origin = webOrigin(sender.url);
  const topOrigin = webOrigin(sender.tab.url);
  if (!origin || !topOrigin || (sender.origin !== undefined && sender.origin !== origin))
    return null;
  return { tabId: sender.tab.id, frameId: sender.frameId, url: sender.url, topOrigin };
}

const str = (v: unknown, max = 1024): v is string => typeof v === "string" && v.length <= max;
const id = (v: unknown, max = 2048): v is string => str(v, max) && v.length > 0;

/** Fresh copy of a plain JSON object within the size cap; `null` otherwise. */
export function webAuthnOptions(v: unknown): Record<string, unknown> | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  try {
    const text = JSON.stringify(v);
    if (new TextEncoder().encode(text).length > MAX_OPTIONS_BYTES) return null;
    return JSON.parse(text) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function sanitizePasskey(
  method: Method,
  p: Record<string, unknown>,
): Record<string, unknown> | null {
  if (method === "passkey_list") return id(p.rp_id, 253) ? { rp_id: p.rp_id } : null;
  const options = webAuthnOptions(p.options);
  if (!options) return null;
  if (method === "passkey_get") {
    return id(p.credential_id) ? { options, credential_id: p.credential_id } : null;
  }
  if (p.item_id === undefined) return { options };
  return id(p.item_id) ? { options, item_id: p.item_id } : null;
}

function customHotpSource(value: unknown): Record<string, string> | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const source = value as Record<string, unknown>;
  if (Object.hasOwn(source, "id") && !Object.hasOwn(source, "label"))
    return id(source.id) ? { id: source.id } : null;
  if (Object.hasOwn(source, "label") && !Object.hasOwn(source, "id"))
    return typeof source.label === "string" && source.label.length > 0
      ? { label: source.label }
      : null;
  return null;
}

/** Rebuilds params from known fields only; `null` when invalid. Never copies a caller `url`. */
function sanitize(method: Method, p: Record<string, unknown>): Record<string, unknown> | null {
  switch (method) {
    case "status":
    case "open_app":
    case "sync":
      return {};
    case "suggest":
      return IOS_SAFARI && p.authenticate === true ? { authenticate: true } : {};
    case "pair":
      return str(p.code) && /^\d{6}$/.test(p.code) ? { code: p.code } : null;
    case "search":
      return str(p.query) ? { query: p.query } : null;
    case "fill":
      return id(p.id)
        ? {
            id: p.id,
            ...(p.add_site === true && { add_site: true }),
            ...(id(p.vault) && id(p.revision) && { vault: p.vault, revision: p.revision }),
          }
        : null;
    case "generate":
      return { copy: p.copy === true };
    case "copy":
      return str(p.id) && COPY_FIELDS.includes(p.field as CopyField)
        ? { id: p.id, field: p.field }
        : null;
    case "consume_hotp":
      return id(p.id) ? { id: p.id } : null;
    case "consume_custom_hotp": {
      const source = customHotpSource(p.source);
      return id(p.id) && source ? { id: p.id, source } : null;
    }
    case "passkey_list":
    case "passkey_create":
    case "passkey_get":
      return sanitizePasskey(method, p);
    case "passkey_frame_create":
    case "passkey_frame_get":
    case "login_check":
    case "login_save":
    case "diagnostics_push":
    case "browser_fill_claim":
    case "browser_fill_done":
    case "safari_fill_poll":
    case "safari_fill_claim":
    case "safari_fill_done":
      // Only background-owned save, agent fill and diagnostic state may supply these payloads.
      return null;
  }
}

export function authorize(
  msg: BridgeCall,
  caller: Caller,
): { ok: true; call: Authorized } | { ok: false; error: "forbidden" | "invalid_request" } {
  const method = msg.method;
  if (!METHODS.includes(method)) return { ok: false, error: "invalid_request" };
  if (caller.kind === "content" && !CONTENT_METHODS.includes(method)) {
    return { ok: false, error: "forbidden" };
  }
  const raw = typeof msg.params === "object" && msg.params !== null ? msg.params : {};
  const params = sanitize(method, raw);
  if (!params) return { ok: false, error: "invalid_request" };
  // A page's content script fills the value it gets; only the popup asks for a clipboard copy.
  if (method === "generate" && caller.kind === "content") params.copy = false;
  // Only the user in the popup may add the page's site to a login; a page never.
  if (method === "fill" && caller.kind === "content") delete params.add_site;
  const needsUrl = URL_METHODS.includes(method);
  const url: UrlSource =
    method === "search"
      ? "active-tab-if-any"
      : needsUrl
        ? caller.kind === "content"
          ? "sender"
          : "active-tab"
        : null;
  const call: Authorized = { method, params, url };
  if (method === "fill") {
    if (id(raw.ticket)) call.ticket = raw.ticket;
    if (caller.kind === "popup" && id(raw.page)) call.page = raw.page;
    if (caller.kind === "content" && COPY_FIELDS.includes(raw.role as CopyField))
      call.role = raw.role as CopyField;
  }
  return { ok: true, call };
}

export const isBridgeCall = (m: unknown): m is BridgeCall =>
  typeof m === "object" &&
  m !== null &&
  (m as { type?: unknown }).type === "bridge" &&
  typeof (m as { method?: unknown }).method === "string";
