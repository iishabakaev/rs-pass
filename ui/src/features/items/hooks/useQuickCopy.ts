import { useLingui } from "@lingui/react/macro";
import { toast } from "sonner";
import { BackendError, type ItemSummary, TOTP_CODE_FIELD, USERNAME_FIELD } from "@/lib/backend";
import { useClipboard } from "@/lib/clipboard";

export type QuickCopyField = "username" | "password" | "code";

/** Which quick copies a list row offers; the list only knows the index tier, so a login
 * without a password or one-time password says so when asked. */
export function quickCopyFields(item: ItemSummary): QuickCopyField[] {
  if (item.trashed) return [];
  if (item.kind === "login") return ["username", "password", "code"];
  if (item.kind === "totp") return ["code"];
  return [];
}

/** Copies from a list row through Rust (auto-clear). Password and code count toward the
 * secret-access limits; the username (index tier) does not. */
export function useQuickCopy() {
  const { t } = useLingui();
  const { copyField } = useClipboard();
  const missing: Record<QuickCopyField, string> = {
    username: t`This item has no username.`,
    password: t`This item has no password.`,
    code: t`This item has no one-time password.`,
  };
  return (item: ItemSummary, field: QuickCopyField) => {
    if (!quickCopyFields(item).includes(field)) {
      toast.info(missing[field]);
      return;
    }
    const ref = { username: USERNAME_FIELD, password: "password", code: TOTP_CODE_FIELD }[field];
    void copyField(item.id, ref, (error) =>
      error instanceof BackendError && error.code === "not_found" ? missing[field] : null,
    );
  };
}
