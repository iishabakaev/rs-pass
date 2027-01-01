import { Plural, Trans } from "@lingui/react/macro";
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

interface CleanUpDuplicatesDialogProps {
  /** Items that go to trash: every copy but the newest, in writable vaults. */
  count: number;
  pending: boolean;
  onConfirm: () => void;
}

/** "Clean up all…": confirmation with the count and where the items go. */
export function CleanUpDuplicatesDialog({
  count,
  pending,
  onConfirm,
}: CleanUpDuplicatesDialogProps) {
  return (
    <AlertDialog>
      <AlertDialogTrigger
        render={
          <Button variant="outline" size="sm" className="max-md:min-h-11" disabled={pending} />
        }
      >
        <Trans>Clean up all…</Trans>
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            <Plural
              value={count}
              one="Move # duplicate to trash?"
              other="Move # duplicates to trash?"
            />
          </AlertDialogTitle>
          <AlertDialogDescription>
            <Trans>
              The newest copy of each item stays and gets the tags, favorite and passkeys of the
              others. You can restore the others from Trash for 30 days.
            </Trans>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>
            <Trans>Cancel</Trans>
          </AlertDialogCancel>
          <AlertDialogAction onClick={onConfirm}>
            <Trans>Move to trash</Trans>
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
