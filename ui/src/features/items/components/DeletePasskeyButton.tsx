import { Trans, useLingui } from "@lingui/react/macro";
import { Trash2Icon } from "lucide-react";
import { IconButton } from "@/components/IconButton";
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
import type { PasskeySummary } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { useDeletePasskey } from "../api/items";

/** Deletes one passkey of login `itemId` after a confirmation. */
export function DeletePasskeyButton({
  itemId,
  passkey,
}: {
  itemId: string;
  passkey: PasskeySummary;
}) {
  const { t } = useLingui();
  const remove = useDeletePasskey();
  const site = passkey.rp_id;
  const account = passkey.user_name;
  return (
    <AlertDialog>
      <AlertDialogTrigger
        render={
          <IconButton
            variant="ghost"
            size="icon-sm"
            className="text-destructive"
            label={t`Delete passkey for ${site}`}
            disabled={remove.isPending}
          />
        }
      >
        <Trash2Icon />
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            <Trans>Delete the passkey for {site}?</Trans>
          </AlertDialogTitle>
          <AlertDialogDescription>
            <Trans>
              You can no longer sign in to {site} as {account} with it. To use a passkey there
              again, create a new one on the site with the browser extension, and remove the old one
              in the site's account settings. History keeps the version before.
            </Trans>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>
            <Trans>Cancel</Trans>
          </AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            onClick={() =>
              remove
                .mutateAsync({ id: itemId, credentialId: passkey.credential_id })
                .catch(toastError)
            }
          >
            <Trans>Delete</Trans>
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
