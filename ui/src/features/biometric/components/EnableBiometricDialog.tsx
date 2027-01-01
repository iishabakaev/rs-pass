import { Trans, useLingui } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { PasswordInput } from "@/components/PasswordInput";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import type { BiometricStatus } from "@/lib/backend";
import { useEnableBiometric } from "../hooks/useEnableBiometric";
import { TurnOnLabel } from "./TurnOnLabel";

interface EnableBiometricDialogProps {
  open: boolean;
  method: BiometricStatus["method"];
  onClose: () => void;
  onEnabled: (status: BiometricStatus) => void;
}

/** Master password, then the OS stores the vault's unlock key behind Touch ID / Hello. */
export function EnableBiometricDialog({
  open,
  method,
  onClose,
  onEnabled,
}: EnableBiometricDialogProps) {
  const { t } = useLingui();
  const { password, setPassword, enable, dismiss, submit } = useEnableBiometric(onClose, onEnabled);

  return (
    <Dialog open={open} onOpenChange={(next) => !next && dismiss()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            <TurnOnLabel method={method} />
          </DialogTitle>
          <DialogDescription>
            <Trans>
              Enter your master password. You still need it if you do not unlock for 14 days.
            </Trans>
          </DialogDescription>
        </DialogHeader>
        <form className="flex flex-col gap-4" onSubmit={submit}>
          <PasswordInput
            autoComplete="current-password"
            aria-label={t`Master password`}
            autoFocus
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          <ErrorText error={enable.error} />
          <Button type="submit" disabled={!password || enable.pending}>
            <Trans>Turn on</Trans>
          </Button>
        </form>
      </DialogContent>
    </Dialog>
  );
}
