import { Trans } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import type { ItemDetail } from "@/lib/backend";
import { useDuplicateDialog } from "../hooks/useDuplicateDialog";

interface DuplicateItemDialogProps {
  item: ItemDetail;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onDone: (id: string) => void;
}

/** Says up front what the copy leaves out: earlier versions, and passkeys (their credential
 * ids must stay unique, so a site would not tell the two apart). */
export function DuplicateItemDialog({
  item,
  open,
  onOpenChange,
  onDone,
}: DuplicateItemDialogProps) {
  const { title, error, pending, changeOpen, confirm } = useDuplicateDialog(
    item,
    onOpenChange,
    onDone,
  );
  return (
    <Dialog open={open} onOpenChange={changeOpen}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            <Trans>Duplicate item?</Trans>
          </DialogTitle>
          <DialogDescription>
            <Trans>
              “{title}” is created in the same vault with all fields. Earlier versions are not
              copied.
            </Trans>
          </DialogDescription>
        </DialogHeader>
        {item.passkeys.length > 0 && (
          <p className="rounded-md border bg-muted/40 px-3 py-2 text-sm">
            <Trans>
              Passkeys are not copied: each passkey belongs to one item, and sites would not tell
              two copies apart.
            </Trans>
          </p>
        )}
        <ErrorText error={error} />
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            <Trans>Cancel</Trans>
          </Button>
          <Button disabled={pending} onClick={() => confirm()}>
            <Trans>Duplicate</Trans>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
