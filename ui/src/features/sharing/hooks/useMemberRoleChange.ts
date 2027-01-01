import { useState } from "react";
import type { MemberRole, MemberView } from "@/lib/backend";
import { useSetMemberRole } from "../api/sharing";

/** Role picked for a member, pending the master password. */
export function useMemberRoleChange(vault: string, member: MemberView) {
  const setRole = useSetMemberRole(vault);
  const [pendingRole, setPendingRole] = useState<MemberRole | null>(null);
  return {
    setRole,
    pendingRole,
    pick: (role: MemberRole) => role !== member.role && setPendingRole(role),
    cancel: () => {
      setPendingRole(null);
      setRole.reset();
    },
    confirm: (password: string) =>
      pendingRole &&
      setRole.mutate(
        { userId: member.user_id, role: pendingRole, password },
        { onSuccess: () => setPendingRole(null) },
      ),
  };
}

export type MemberRoleChange = ReturnType<typeof useMemberRoleChange>;
