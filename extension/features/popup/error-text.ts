import { t } from "@lingui/core/macro";
import { type ErrorCode, isErrorCode } from "@/lib/bridge/protocol";
import { diagnosticCode, type ErrorOperation } from "@/lib/diagnostic-code";

export const errorCode = (err: unknown): ErrorCode => {
  const code = (err as { code?: unknown } | null)?.code;
  return isErrorCode(code) ? code : "internal";
};

export function errorText(code: ErrorCode, method: ErrorOperation): string {
  const message = errorMessage(code);
  const diagnostic = diagnosticCode(method, code);
  return diagnostic ? `${message} [${diagnostic}]` : message;
}

function errorMessage(code: ErrorCode): string {
  switch (code) {
    case "locked":
      return t`rs-pass is locked.`;
    case "not_paired":
      return t`Connect this browser to the rs-pass desktop app.`;
    case "pairing_denied":
      return t`Pairing was denied in rs-pass.`;
    case "timeout":
      return t`rs-pass did not answer in time.`;
    case "url_mismatch":
      return t`This login does not belong to the current page.`;
    case "no_tab":
      return t`Open a web page to fill this login.`;
    case "reauth_required":
      return t`Confirm your master password in rs-pass, then try again.`;
    case "not_found":
      return t`This item no longer exists.`;
    case "read_only":
      return t`This login is in a vault you can only view.`;
    default:
      return t`Something went wrong. Try again.`;
  }
}
