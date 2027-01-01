import { type ErrorCode, isErrorCode, type Method } from "./bridge/protocol";

export type DiagnosticOperation = Exclude<Method, "diagnostics_push">;
export type ErrorOperation = DiagnosticOperation | "diagnostics";

const steps = {
  status: "CONNECT",
  pair: "PAIR",
  suggest: "SUGGEST",
  search: "SEARCH",
  fill: "FILL",
  browser_fill_claim: "FILL",
  browser_fill_done: "FILL",
  safari_fill_poll: "FILL",
  safari_fill_claim: "FILL",
  safari_fill_done: "FILL",
  copy: "COPY",
  consume_hotp: "COPY",
  consume_custom_hotp: "COPY",
  open_app: "CONNECT",
  sync: "SYNC",
  generate: "GENERATE",
  passkey_list: "PASSKEYLIST",
  passkey_create: "PASSKEYCREATE",
  passkey_get: "PASSKEYGET",
  passkey_frame_create: "PASSKEYCREATE",
  passkey_frame_get: "PASSKEYGET",
  login_check: "LOGINCHECK",
  login_save: "LOGINSAVE",
  diagnostics: "DEBUG",
} as const satisfies Record<ErrorOperation, string>;

const causes = {
  not_paired: null,
  locked: null,
  denied: null,
  agents_off: null,
  vault_not_allowed: null,
  ambiguous: null,
  pairing_denied: "BRIDGE-PAIRING",
  timeout: "BRIDGE-TIMEOUT",
  url_mismatch: "VAULT-URL",
  no_tab: "TAB-MISSING",
  reauth_required: "BRIDGE-REAUTH",
  not_found: "VAULT-NOTFOUND",
  read_only: "VAULT-READONLY",
  invalid_request: "BRIDGE-INVALID",
  desktop_not_running: "BRIDGE-OFFLINE",
  host_missing: "HOST-MISSING",
  passkey_exists: "PASSKEY-EXISTS",
  forbidden: "BRIDGE-FORBIDDEN",
  internal: "APP",
} as const satisfies Record<ErrorCode, string | null>;

/** Only fixed protocol vocabulary can become a public diagnostic code. */
export function diagnosticCode(method: ErrorOperation | null, code: ErrorCode): string | null {
  if (!isErrorCode(code) || (method !== null && !Object.hasOwn(steps, method))) return null;
  const cause = causes[code];
  return cause ? `EXT-${method === null ? "CONNECT" : steps[method]}-${cause}` : null;
}
