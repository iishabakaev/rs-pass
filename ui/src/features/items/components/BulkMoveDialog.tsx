import { Plural, Trans, useLingui } from "@lingui/react/macro";
import { FolderInputIcon } from "lucide-react";
import { ErrorText } from "@/components/ErrorText";
import { IconButton } from "@/components/IconButton";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { VaultSelect } from "@/components/VaultSelect";
import { useBulkMove } from "../hooks/useBulkMove";

/** Several vaults only. Items already in the target stay. */
export function BulkMoveDialog({ ids, onDone }: { ids: string[]; onDone: () => void }) {
  const { t } = useLingui();
  const { offered, targets, move, open, setOpen, chosen, setTarget, submit } = useBulkMove(
    ids,
    onDone,
  );
  if (!offered) return null;
  const count = ids.length;
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger
        render={<IconButton variant="ghost" label={t`Move to vault`} disabled={count === 0} />}
      >
        <FolderInputIcon />
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            <Plural
              value={count}
              one="Move # item to another vault"
              other="Move # items to another vault"
            />
          </DialogTitle>
          <DialogDescription>
            <Trans>Each item moves with all its earlier versions.</Trans>
          </DialogDescription>
        </DialogHeader>
        <VaultSelect label={t`Vault`} vaults={targets} value={chosen} onChange={setTarget} />
        {targets.find((v) => v.id === chosen)?.shared && (
          <p role="note" className="text-sm text-destructive">
            <Trans>Earlier versions, including old passwords, become visible to all members.</Trans>
          </p>
        )}
        <ErrorText error={move.error} />
        <DialogFooter>
          <Button disabled={!chosen || move.isPending} onClick={submit}>
            <Trans>Move</Trans>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
