import { Trans, useLingui } from "@lingui/react/macro";
import { UserMinusIcon } from "lucide-react";
import { useState } from "react";
import { IconButton } from "@/components/IconButton";
import { PasswordConfirmDialog } from "@/components/PasswordConfirmDialog";
import { useRemoveMember } from "../api/sharing";

interface RemoveMemberButtonProps {
  vault: string;
  userId: string;
  name: string;
}

export function RemoveMemberButton({ vault, userId, name }: RemoveMemberButtonProps) {
  const { t } = useLingui();
  const [open, setOpen] = useState(false);
  const remove = useRemoveMember(vault);
  return (
    <>
      <IconButton
        variant="ghost"
        size="icon-sm"
        label={t`Remove ${name}`}
        disabled={remove.isPending}
        onClick={() => setOpen(true)}
      >
        <UserMinusIcon />
      </IconButton>
      <PasswordConfirmDialog
        open={open}
        onOpenChange={(next) => {
          setOpen(next);
          if (!next) remove.reset();
        }}
        title={<Trans>Remove {name} from this vault?</Trans>}
        description={
          <Trans>
            The vault keys change, so they get nothing new and their later changes are refused. They
            keep what already synced to their devices: change the passwords of items they could see.
          </Trans>
        }
        confirmLabel={<Trans>Remove</Trans>}
        destructive
        pending={remove.isPending}
        error={remove.error}
        onConfirm={(password) =>
          remove.mutate({ userId, password }, { onSuccess: () => setOpen(false) })
        }
      />
    </>
  );
}
