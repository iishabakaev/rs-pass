import { Trans, useLingui } from "@lingui/react/macro";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { ErrorText } from "@/components/ErrorText";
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
import { backend } from "@/lib/backend";
import { setVaultStatus } from "../api/status";

/** Lost master password: set this device's vaults aside and start at first run. */
export function ForgotPasswordReset() {
  const { t } = useLingui();
  const client = useQueryClient();
  const reset = useMutation({
    mutationFn: () => backend.vaultReset(),
    // Locked: vault data is already out of the cache.
    onSuccess: (folder) => {
      setVaultStatus(client, "uninitialized");
      toast.success(t`Old vaults moved to ${folder}`);
    },
  });
  return (
    <AlertDialog>
      <AlertDialogTrigger render={<Button variant="link" className="self-start px-0" />}>
        <Trans>Forgot master password?</Trans>
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            <Trans>Start over on this device?</Trans>
          </AlertDialogTitle>
          <AlertDialogDescription>
            <Trans>
              Nobody can recover the master password. Starting over moves this device's vaults to a
              backup folder, where they stay locked: if you remember the password, move them back.
              Then you create a new vault or join one. Copies on other devices, sync folders and
              servers are not touched.
            </Trans>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <ErrorText error={reset.error} />
        <AlertDialogFooter>
          <AlertDialogCancel>
            <Trans>Cancel</Trans>
          </AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={reset.isPending}
            onClick={() => reset.mutate()}
          >
            <Trans>Start over</Trans>
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
