import { Trans, useLingui } from "@lingui/react/macro";
import { UserMinusIcon } from "lucide-react";
import { useState } from "react";
import { IconButton } from "@/components/IconButton";
import { PasswordConfirmDialog } from "@/components/PasswordConfirmDialog";
import { Badge } from "@/components/ui/badge";
import type { ServiceAccountView } from "@/lib/backend";
import { useRemoveServiceAccount } from "../../api/service";
import { useRoleOptions } from "../../hooks/useRoles";

interface Props {
  vault: string;
  account: ServiceAccountView;
}

export function ServiceAccountRow({ vault, account }: Props) {
  const { t } = useLingui();
  const roles = useRoleOptions();
  const remove = useRemoveServiceAccount(vault);
  const [open, setOpen] = useState(false);
  const { name } = account;
  return (
    <li className="flex items-center gap-2 py-2 text-sm">
      <span className="min-w-0 flex-1 truncate font-medium">{name}</span>
      {account.removed ? (
        <Badge variant="outline">
          <Trans>Removed</Trans>
        </Badge>
      ) : (
        <>
          <span className="text-muted-foreground">
            {roles.find((r) => r.value === account.role)?.label}
          </span>
          <IconButton
            variant="ghost"
            size="icon-sm"
            label={t`Remove service account ${name}`}
            onClick={() => setOpen(true)}
          >
            <UserMinusIcon />
          </IconButton>
        </>
      )}
      <RemoveServiceAccountDialog
        name={name}
        open={open}
        onOpenChange={(next) => {
          setOpen(next);
          if (!next) remove.reset();
        }}
        remove={remove}
        onConfirm={(password) =>
          remove.mutate({ userId: account.user_id, password }, { onSuccess: () => setOpen(false) })
        }
      />
    </li>
  );
}

interface RemoveServiceAccountDialogProps {
  name: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  remove: ReturnType<typeof useRemoveServiceAccount>;
  onConfirm: (password: string) => void;
}

function RemoveServiceAccountDialog({
  name,
  open,
  onOpenChange,
  remove,
  onConfirm,
}: RemoveServiceAccountDialogProps) {
  return (
    <PasswordConfirmDialog
      open={open}
      onOpenChange={onOpenChange}
      title={<Trans>Remove service account {name}?</Trans>}
      description={
        <Trans>
          Its token stops working for this vault and the vault keys change. It keeps what it already
          read: change those secrets if the token may have leaked.
        </Trans>
      }
      confirmLabel={<Trans>Remove</Trans>}
      destructive
      pending={remove.isPending}
      error={remove.error}
      onConfirm={onConfirm}
    />
  );
}
