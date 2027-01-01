import { plural } from "@lingui/core/macro";
import { Plural, Trans } from "@lingui/react/macro";
import type { ReactElement } from "react";
import { toast } from "sonner";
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
import { toastError } from "@/lib/backend-errors";
import { usePurgeItems } from "../api/items";

interface PurgeItemsDialogProps {
  /** Trashed items to delete for good. */
  ids: string[];
  /** Button that opens the confirmation. */
  trigger: ReactElement;
  onDone?: () => void;
}

/** Confirmation with the count, then deletes the items and their history for good. */
export function PurgeItemsDialog({ ids, trigger, onDone }: PurgeItemsDialogProps) {
  const purge = usePurgeItems();
  const count = ids.length;
  const confirm = () =>
    purge.mutateAsync(ids).then((purged) => {
      toast.success(
        plural(purged, {
          one: "# item deleted permanently",
          other: "# items deleted permanently",
        }),
      );
      onDone?.();
    }, toastError);

  return (
    <AlertDialog>
      <AlertDialogTrigger render={trigger} />
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            <Plural
              value={count}
              one="Delete # item permanently?"
              other="Delete # items permanently?"
            />
          </AlertDialogTitle>
          <AlertDialogDescription>
            <Trans>This removes the items and their history. It cannot be undone.</Trans>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>
            <Trans>Cancel</Trans>
          </AlertDialogCancel>
          <AlertDialogAction variant="destructive" onClick={() => void confirm()}>
            <Trans>Delete</Trans>
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
