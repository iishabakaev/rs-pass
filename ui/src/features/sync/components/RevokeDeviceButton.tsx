import { Trans, useLingui } from "@lingui/react/macro";
import { useState } from "react";
import { PasswordConfirmDialog } from "@/components/PasswordConfirmDialog";
import { Button } from "@/components/ui/button";
import { useSyncRevoke } from "../api/sync";

interface RevokeDeviceButtonProps {
  vault: string;
  device: string;
  name: string;
}

/** A lost or old device of this vault: refused from now on, after the master password. */
export function RevokeDeviceButton({ vault, device, name }: RevokeDeviceButtonProps) {
  const { t } = useLingui();
  const [open, setOpen] = useState(false);
  const revoke = useSyncRevoke(vault);
  return (
    <>
      <Button
        variant="ghost"
        size="sm"
        className="text-destructive"
        aria-label={t`Revoke ${name}…`}
        onClick={() => setOpen(true)}
      >
        <Trans>Revoke…</Trans>
      </Button>
      <PasswordConfirmDialog
        open={open}
        onOpenChange={(next) => {
          setOpen(next);
          if (!next) revoke.clearError();
        }}
        title={<Trans>Revoke {name}?</Trans>}
        description={
          <Trans>
            Your other devices refuse its changes from now on and the vault gets new keys, so it
            receives nothing new. What already synced to it stays there. If it was lost unlocked, or
            someone may know your master password and Secret Key, also change the Secret Key in
            Settings → Account.
          </Trans>
        }
        confirmLabel={<Trans>Revoke</Trans>}
        destructive
        pending={revoke.pending}
        error={revoke.error}
        onConfirm={async (password) => {
          if ((await revoke.run(device, password)).ok) setOpen(false);
        }}
      />
    </>
  );
}
