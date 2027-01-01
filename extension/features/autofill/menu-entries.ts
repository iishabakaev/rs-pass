import { t } from "@lingui/core/macro";
import type { Methods, Suggestion } from "@/lib/bridge/protocol";
import type { FieldRole } from "@/lib/forms/detect";
import type { MenuEntry } from "@/lib/inline-menu/inline-menu";
import { IOS_SAFARI } from "@/lib/ios-safari";

export type SuggestResult = Methods["suggest"]["result"];

export const UNLOCK_KEY = "rs-pass:unlock";
export const GENERATE_KEY = "rs-pass:generate";

const fitsRole = (s: Suggestion, role: FieldRole) =>
  s.match !== null && (role === "totp" ? s.has_totp : role === "password" ? s.has_password : true);

export function loginEntries(
  result: SuggestResult,
  role: FieldRole,
  embedded = false,
): MenuEntry[] {
  if (IOS_SAFARI) {
    const items = result.items.filter((item) => fitsRole(item, role));
    if (items.length)
      return items.map((s) => ({ key: s.id, title: s.title, subtitle: s.username }));
    if (result.unlocked || embedded) return [];
    return [{ key: UNLOCK_KEY, title: t`Unlock to see matching logins` }];
  }
  if (!result.unlocked) {
    const items = result.items.filter((s) => s.kind === "login" && s.match !== null);
    if (!items.length) return [{ key: UNLOCK_KEY, title: t`Unlock in rs-pass` }];
    return items.map((s) => ({
      key: s.id,
      title: s.title,
      subtitle: [s.username, t`Unlock to fill`].filter(Boolean).join(" · "),
      requiresUnlock: true,
    }));
  }
  return result.items
    .filter((s) => fitsRole(s, role))
    .map((s) => ({ key: s.id, title: s.title, subtitle: s.username }));
}

export const generateEntry = (): MenuEntry => ({
  key: GENERATE_KEY,
  title: t`Generate strong password`,
  subtitle: t`Fills the new password and its confirmation`,
});
