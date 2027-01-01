import { Trans } from "@lingui/react/macro";
import { useState } from "react";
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
import { Button } from "@/components/ui/button";
import { useSyncDeleteFromServer } from "../api/sync";

type Step = "warn" | "confirm" | null;

/** Owners of a server-synced vault: two confirmations, the second with the master password. */
export function DeleteFromServerButton({ vault, name }: { vault: string; name: string }) {
  const [step, setStep] = useState<Step>(null);
  const remove = useSyncDeleteFromServer(vault);
  return (
    <>
      <Button variant="outline" className="text-destructive" onClick={() => setStep("warn")}>
        <Trans>Delete from server…</Trans>
      </Button>
      <AlertDialog open={step === "warn"} onOpenChange={(open) => !open && setStep(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              <Trans>Delete {name} from the server?</Trans>
            </AlertDialogTitle>
            <AlertDialogDescription>
              <Trans>
                The server deletes this vault with all its history. Your other devices and every
                member can no longer sync it there, and invites through this server stop working.
                Copies on devices stay, this one included. This cannot be undone on the server.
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
        title={<Trans>Delete {name} from the server for good?</Trans>}
        description={<Trans>Enter your master password to delete it.</Trans>}
        confirmLabel={<Trans>Delete from server</Trans>}
        destructive
        pending={remove.isPending}
        error={remove.error}
        onConfirm={(password) => remove.mutate(password, { onSuccess: () => setStep(null) })}
      />
    </>
  );
}
