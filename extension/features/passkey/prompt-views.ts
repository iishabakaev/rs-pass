import { t } from "@lingui/core/macro";
import type { ErrorCode, PasskeyAccount, Suggestion } from "@/lib/bridge/protocol";
import { diagnosticCode } from "@/lib/diagnostic-code";
import type { PromptChoice, PromptView } from "@/lib/prompt";

/** Host element of the passkey prompt. */
export const PASSKEY_TAG = "rs-pass-passkey";

export const SAVE = "save";
export const SAVE_NEW = "save-new";
export const OTHER_DEVICE = "other-device";
export const UNLOCK = "unlock";
export const RETRY = "retry";
const CLOSE = "close";

const ACCOUNT_PREFIX = "account:";

/** Index into the shown accounts, or -1 for any other key. */
export const accountIndex = (key: string): number =>
  key.startsWith(ACCOUNT_PREFIX) ? Number(key.slice(ACCOUNT_PREFIX.length)) : -1;

const otherDevice = (): PromptChoice => ({ key: OTHER_DEVICE, label: t`Use another device` });

export function createView(
  rpId: string,
  userName: string | null,
  target: Suggestion | null,
): PromptView {
  const title = target?.title ?? "";
  const where = target ? t`Adds it to the login “${title}”.` : t`Creates a new login.`;
  const actions: PromptChoice[] = [{ key: SAVE, label: t`Save`, primary: true }];
  if (target) actions.push({ key: SAVE_NEW, label: t`Save as new login` });
  actions.push(otherDevice());
  return {
    title: t`Save passkey for ${rpId} in rs-pass?`,
    note: userName ? `${userName} · ${where}` : where,
    actions,
  };
}

export function getView(rpId: string, accounts: PasskeyAccount[]): PromptView {
  return {
    title: t`Sign in to ${rpId} with rs-pass`,
    accounts: accounts.map((a, i) => ({
      key: `${ACCOUNT_PREFIX}${i}`,
      label: a.user_name,
      detail: a.user_display_name !== a.user_name ? a.user_display_name : null,
    })),
    actions: [otherDevice()],
  };
}

/** The desktop failed after the user chose; the code also appears in extension diagnostics. */
export function failedView(op: "create" | "get", rpId: string, error: ErrorCode): PromptView {
  const code = diagnosticCode(op === "create" ? "passkey_create" : "passkey_get", error);
  return {
    title:
      op === "create"
        ? t`rs-pass could not save the passkey for ${rpId}`
        : t`rs-pass could not sign in to ${rpId}`,
    note: code
      ? t`Error: ${code}. Details are in extension diagnostics.`
      : t`Connect this browser to the rs-pass desktop app.`,
    actions: [{ key: CLOSE, label: t`Close`, primary: true }, otherDevice()],
  };
}

export function lockedView(rpId: string): PromptView {
  return {
    title: t`Unlock rs-pass to use passkeys on ${rpId}`,
    actions: [{ key: UNLOCK, label: t`Unlock in rs-pass`, primary: true }, otherDevice()],
  };
}

export function waitingView(): PromptView {
  return {
    title: t`Waiting for rs-pass to unlock…`,
    note: t`Unlock rs-pass, then continue here.`,
    actions: [{ key: RETRY, label: t`Try again`, primary: true }, otherDevice()],
  };
}
