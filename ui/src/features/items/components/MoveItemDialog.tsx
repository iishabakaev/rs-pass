import { Trans, useLingui } from "@lingui/react/macro";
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
import { VaultSelect } from "@/components/VaultSelect";
import type { ItemDetail, VaultSummary } from "@/lib/backend";
import { useMoveItemDialog } from "../hooks/useMoveItemDialog";

interface MoveItemDialogProps {
  item: ItemDetail;
  /** `useMoveTargets`: offer the move only when this is not empty. */
  others: VaultSummary[];
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

/** The copy gets a new id; history stays with the trashed original. */
export function MoveItemDialog({ item, others, open, onOpenChange }: MoveItemDialogProps) {
  const { t } = useLingui();
  const { chosen, setTarget, shared, error, pending, submit } = useMoveItemDialog(
    item,
    others,
    onOpenChange,
  );

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            <Trans>Move “{item.title}” to another vault</Trans>
          </DialogTitle>
          <DialogDescription>
            <Trans>The item moves with all its earlier versions and leaves this vault.</Trans>
          </DialogDescription>
        </DialogHeader>
        <VaultSelect label={t`Vault`} vaults={others} value={chosen} onChange={setTarget} />
        {shared && (
          <p role="note" className="text-sm text-destructive">
            <Trans>Earlier versions, including old passwords, become visible to all members.</Trans>
          </p>
        )}
        <ErrorText error={error} />
        <DialogFooter>
          <Button disabled={!chosen || pending} onClick={() => submit()}>
            <Trans>Move</Trans>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
