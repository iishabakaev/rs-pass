import { Trans, useLingui } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import type { ItemVersion } from "@/lib/backend";
import { useItemHistory, useRestoreVersion } from "../api/items";

interface ItemHistoryDialogProps {
  itemId: string;
  /** Versions are listed without "Restore". */
  readOnly: boolean;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

export function ItemHistoryDialog({
  itemId,
  readOnly,
  open,
  onOpenChange,
}: ItemHistoryDialogProps) {
  const history = useItemHistory(itemId, open);
  const restore = useRestoreVersion();
  const versions = history.data ?? [];

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            <Trans>Version history</Trans>
          </DialogTitle>
          <DialogDescription>
            <Trans>Restoring keeps the current version in history.</Trans>
          </DialogDescription>
        </DialogHeader>
        <ErrorText error={history.error ?? restore.error} />
        {history.isSuccess && versions.length === 0 && (
          <p className="text-sm text-muted-foreground">
            <Trans>No earlier versions.</Trans>
          </p>
        )}
        <ul className="flex max-h-80 flex-col divide-y overflow-y-auto">
          {versions.map((v) => (
            <HistoryRow
              key={v.version}
              version={v}
              readOnly={readOnly}
              pending={restore.isPending}
              onRestore={() =>
                restore.mutateAsync({ id: itemId, version: v.version }).then(
                  () => onOpenChange(false),
                  () => {},
                )
              }
            />
          ))}
        </ul>
      </DialogContent>
    </Dialog>
  );
}

function HistoryRow({
  version: v,
  readOnly,
  pending,
  onRestore,
}: {
  version: ItemVersion;
  readOnly: boolean;
  pending: boolean;
  onRestore: () => void;
}) {
  const { i18n } = useLingui();
  return (
    <li className="flex items-center gap-3 py-2">
      <div className="min-w-0 flex-1">
        <p className="truncate text-sm font-medium">{v.title}</p>
        <p className="text-xs text-muted-foreground">
          {i18n.date(v.modified, { dateStyle: "medium", timeStyle: "short" })}
        </p>
      </div>
      <Button
        variant="outline"
        size="sm"
        hidden={readOnly}
        disabled={pending}
        onClick={() => onRestore()}
      >
        <Trans>Restore</Trans>
      </Button>
    </li>
  );
}
