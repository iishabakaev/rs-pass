import { Trans } from "@lingui/react/macro";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { toastError } from "@/lib/backend-errors";
import { useLeaveVault } from "../api/sharing";

export function LeaveVaultButton({ vault, name }: { vault: string; name: string }) {
  const leave = useLeaveVault(vault);
  return (
    <AlertDialog>
      <AlertDialogTrigger
        render={
          <Button
            variant="outline"
            className="self-start text-destructive"
            disabled={leave.isPending}
          />
        }
      >
        <Trans>Leave vault…</Trans>
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            <Trans>Leave {name}?</Trans>
          </AlertDialogTitle>
          <AlertDialogDescription>
            <Trans>
              You stop receiving changes from the other members. The copy on this device stays,
              read-only; delete it from this device in Settings → Vaults when you no longer need it.
            </Trans>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>
            <Trans>Cancel</Trans>
          </AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            onClick={() => leave.mutate(undefined, { onError: toastError })}
          >
            <Trans>Leave vault</Trans>
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
