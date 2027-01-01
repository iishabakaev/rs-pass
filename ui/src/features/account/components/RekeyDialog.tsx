import { Trans, useLingui } from "@lingui/react/macro";
import { KeyRoundIcon } from "lucide-react";
import type { ReactNode } from "react";
import { ErrorText } from "@/components/ErrorText";
import { PasswordInput } from "@/components/PasswordInput";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import type { EmergencyKit } from "@/lib/backend";
import { useRekeyDialog } from "../hooks/useRekeyDialog";
import { NotRekeyedList } from "./NotRekeyedList";

export function RekeyDialog({
  renderKit,
}: {
  renderKit: (kit: EmergencyKit, onDone: () => void) => ReactNode;
}) {
  const dialog = useRekeyDialog();
  const { open, setOpen, changeStep, kit, report, close, pending } = dialog;
  return (
    <Dialog open={open} onOpenChange={(next) => (next ? setOpen(true) : !pending && close())}>
      <DialogTrigger render={<Button variant="outline" className="self-start" />}>
        <KeyRoundIcon />
        <Trans>Change Secret Key…</Trans>
      </DialogTrigger>
      <DialogContent
        className="max-h-[90dvh] overflow-y-auto sm:max-w-lg"
        showCloseButton={!pending}
      >
        {report ? (
          <>
            <DialogTitle>
              <Trans>Check each vault</Trans>
            </DialogTitle>
            <NotRekeyedList report={report} />
            <Button onClick={close}>
              <Trans>Done</Trans>
            </Button>
          </>
        ) : kit ? (
          <>
            <DialogTitle>
              <Trans>Save the new Emergency Kit first</Trans>
            </DialogTitle>
            <DialogDescription>
              <Trans>
                No key has changed yet. Keep the old kit. You will need the saved new key to
                confirm.
              </Trans>
            </DialogDescription>
            {renderKit(kit, () => changeStep("confirm"))}
            <Button variant="outline" onClick={close}>
              <Trans>Cancel</Trans>
            </Button>
          </>
        ) : (
          <RekeyForm {...dialog} />
        )}
      </DialogContent>
    </Dialog>
  );
}

function RekeyForm({
  step,
  changeStep,
  submit,
  error,
  pending,
}: ReturnType<typeof useRekeyDialog>) {
  const { t } = useLingui();
  return (
    <form className="flex flex-col gap-4" onSubmit={submit} key={step}>
      <DialogHeader>
        <DialogTitle>
          {step === "resume" ? (
            <Trans>Resume key change</Trans>
          ) : (
            <Trans>Change your Secret Key?</Trans>
          )}
        </DialogTitle>
        <DialogDescription>
          {step === "resume" ? (
            <Trans>Enter both keys from the same change. Reconnect unavailable vaults first.</Trans>
          ) : (
            <Trans>
              Sync your trusted devices first. Change the key on one device only. Concurrent changes
              can freeze shared vaults.
            </Trans>
          )}
        </DialogDescription>
      </DialogHeader>
      <p className="text-sm">
        <Trans>
          Keep both Emergency Kits. Old files and backups still need the old key. After a change,
          biometric unlock turns off and other devices must join again.
        </Trans>
      </p>
      <Label htmlFor="rekey-password">{t`Master password`}</Label>
      <PasswordInput id="rekey-password" name="password" autoComplete="current-password" required />
      {step === "resume" && (
        <>
          <Label htmlFor="rekey-old">{t`Old Secret Key`}</Label>
          <PasswordInput id="rekey-old" name="old" autoComplete="off" required />
        </>
      )}
      {step !== "prepare" && (
        <>
          <Label htmlFor="rekey-saved">{t`New Secret Key from the saved kit`}</Label>
          <PasswordInput id="rekey-saved" name="saved" autoComplete="off" required />
        </>
      )}
      <ErrorText error={error} />
      <Button
        type="submit"
        variant={step === "prepare" ? "default" : "destructive"}
        disabled={pending}
      >
        {step === "prepare" ? (
          <Trans>Prepare Emergency Kit</Trans>
        ) : (
          <Trans>Confirm key change</Trans>
        )}
      </Button>
      {step === "prepare" && (
        <Button
          type="button"
          variant="outline"
          disabled={pending}
          onClick={() => changeStep("resume")}
        >
          <Trans>Resume key change</Trans>
        </Button>
      )}
    </form>
  );
}
