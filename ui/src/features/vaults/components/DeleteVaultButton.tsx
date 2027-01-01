import { Trans, useLingui } from "@lingui/react/macro";
import { Trash2Icon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { IconButton } from "@/components/IconButton";
import { PasswordConfirmDialog } from "@/components/PasswordConfirmDialog";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { useDeleteVault } from "../api/vaults";

type Step = "warn" | "confirm" | null;

/** Any vault but the personal one: a warning, then the master password. This device only. */
export function DeleteVaultButton({ id, name }: { id: string; name: string }) {
  const { t } = useLingui();
  const [step, setStep] = useState<Step>(null);
  const remove = useDeleteVault();
  return (
    <>
      <IconButton
        variant="ghost"
        size="icon-sm"
        label={t`Delete ${name} from this device`}
        onClick={() => setStep("warn")}
      >
        <Trash2Icon />
      </IconButton>
      <AlertDialog open={step === "warn"} onOpenChange={(open) => !open && setStep(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              <Trans>Delete {name} from this device?</Trans>
            </AlertDialogTitle>
            <AlertDialogDescription>
              <Trans>
                The vault and its items are deleted on this device only. Its sync folder or server,
                your other devices and other members keep it; join it again to get it back. Changes
                that have not synced yet are lost. You stay a member of a shared vault: leave it
                first to stop that.
              </Trans>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>
              <Trans>Cancel</Trans>
            </AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={() => setStep("confirm")}>
              <Trans>Continue</Trans>
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <PasswordConfirmDialog
        open={step === "confirm"}
        onOpenChange={(open) => {
          if (open) return;
          setStep(null);
          remove.reset();
        }}
        title={<Trans>Delete {name} from this device?</Trans>}
        description={<Trans>Enter your master password to delete it.</Trans>}
        confirmLabel={<Trans>Delete from this device</Trans>}
        destructive
        pending={remove.isPending}
        error={remove.error}
        onConfirm={(password) =>
          remove.mutate(
            { id, password },
            {
              onSuccess: () => {
                setStep(null);
                toast.success(t`${name} was deleted from this device`);
              },
            },
          )
        }
      />
    </>
  );
}
