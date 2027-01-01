import { Trans, useLingui } from "@lingui/react/macro";
import { PasswordConfirmDialog } from "@/components/PasswordConfirmDialog";
import { Badge } from "@/components/ui/badge";
import type { MemberView } from "@/lib/backend";
import { type MemberRoleChange, useMemberRoleChange } from "../hooks/useMemberRoleChange";
import { useMemberName, useRoleOptions } from "../hooks/useRoles";
import { RemoveMemberButton } from "./RemoveMemberButton";
import { RoleSelect } from "./RoleSelect";

interface MemberRowProps {
  vault: string;
  member: MemberView;
  /** This account owns the vault: may change other members. */
  manage: boolean;
}

export function MemberRow({ vault, member, manage }: MemberRowProps) {
  const { t } = useLingui();
  const name = useMemberName(member);
  const roles = useRoleOptions();
  const change = useMemberRoleChange(vault, member);
  const editable = manage && !member.me && !member.removed;
  const roleLabel = roles.find((r) => r.value === change.pendingRole)?.label ?? "";
  return (
    <li className="flex items-center gap-2 py-2">
      <div className="min-w-0 flex-1">
        <p className={member.me ? "text-sm font-medium" : "truncate font-mono text-sm"}>{name}</p>
        {member.removed && (
          <Badge variant="outline">
            <Trans>Removed</Trans>
          </Badge>
        )}
      </div>
      {editable ? (
        <>
          <RoleSelect
            aria-label={t`Role of ${name}`}
            value={member.role}
            disabled={change.setRole.isPending}
            onChange={change.pick}
          />
          <RemoveMemberButton vault={vault} userId={member.user_id} name={name} />
          <ChangeRoleDialog name={name} roleLabel={roleLabel} change={change} />
        </>
      ) : (
        !member.removed && (
          <span className="text-sm text-muted-foreground">
            {roles.find((r) => r.value === member.role)?.label}
          </span>
        )
      )}
    </li>
  );
}

interface ChangeRoleDialogProps {
  name: string;
  roleLabel: string;
  change: MemberRoleChange;
}

function ChangeRoleDialog({ name, roleLabel, change }: ChangeRoleDialogProps) {
  return (
    <PasswordConfirmDialog
      open={change.pendingRole !== null}
      onOpenChange={(open) => {
        if (open) return;
        change.cancel();
      }}
      title={
        <Trans>
          Make {name} {roleLabel}?
        </Trans>
      }
      description={<Trans>The new role applies from the next sync.</Trans>}
      confirmLabel={<Trans>Change role</Trans>}
      pending={change.setRole.isPending}
      error={change.setRole.error}
      onConfirm={change.confirm}
    />
  );
}
