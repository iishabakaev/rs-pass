import { Trans, useLingui } from "@lingui/react/macro";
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
import { useSyncDetach } from "../api/sync";

/** Stop syncing here, e.g. to switch between folder and server. */
export function DetachSyncButton({
  vault,
  method,
}: {
  vault: string;
  method?: "folder" | "server" | "p2p";
}) {
  const { t } = useLingui();
  const detach = useSyncDetach(vault, method ?? null);
  const button = method
    ? { folder: t`Disconnect folder…`, server: t`Disconnect server…`, p2p: t`Disconnect Direct…` }[
        method
      ]
    : t`Stop syncing…`;
  const title = method
    ? {
        folder: t`Disconnect this folder?`,
        server: t`Disconnect this server?`,
        p2p: t`Disconnect Direct sync?`,
      }[method]
    : t`Stop syncing on this device?`;
  return (
    <AlertDialog>
      <AlertDialogTrigger
        render={
          <Button variant="outline" className="text-destructive" disabled={detach.isPending} />
        }
      >
        {button}
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>
            {method ? (
              <Trans>
                Your other sync methods keep working. This disconnects the selected method on this
                device.
              </Trans>
            ) : (
              <Trans>
                Changes made here no longer reach your other devices, and theirs no longer arrive.
                Nothing is deleted from the folder or server. To move all devices to a new folder or
                server, stop syncing on each of them and set up the new one; the first device to
                move uploads its full copy of the vault.
              </Trans>
            )}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>
            <Trans>Cancel</Trans>
          </AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            onClick={() => detach.mutate(undefined, { onError: toastError })}
          >
            {method ? <Trans>Disconnect</Trans> : <Trans>Stop syncing</Trans>}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
