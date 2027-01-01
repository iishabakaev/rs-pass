import { useLingui } from "@lingui/react/macro";
import type { MemberKeyView, MemberRole } from "@/lib/backend";

/** Role names in the order offered when inviting. */
export function useRoleOptions(): { value: MemberRole; label: string }[] {
  const { t } = useLingui();
  return [
    { value: "editor", label: t`Editor` },
    { value: "viewer", label: t`Viewer` },
    { value: "owner", label: t`Owner` },
  ];
}

/** "You" for this account, else the start and end of the member key. */
export function useMemberName(member: { key: MemberKeyView; me: boolean }): string {
  const { t } = useLingui();
  const { key } = member.key;
  return member.me ? t`You` : `${key.slice(0, 10)}…${key.slice(-4)}`;
}
