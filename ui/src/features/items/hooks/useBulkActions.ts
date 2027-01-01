import { plural } from "@lingui/core/macro";
import { useLingui } from "@lingui/react/macro";
import { toast } from "sonner";
import type { BatchOp, ItemSummary } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { useVaultList, writable } from "@/lib/vaults";
import { useBatchItems } from "../api/items";
import type { Selection } from "./useSelection";

/** The selected rows of `items` and batch operations on those in writable vaults. */
export function useBulkActions(selection: Selection, items: ItemSummary[]) {
  const { t } = useLingui();
  const batch = useBatchItems();
  const readOnly = new Set(
    useVaultList()
      .filter((v) => !writable(v))
      .map((v) => v.id),
  );
  const chosen = items.filter((i) => selection.selected.has(i.id));
  const ids = chosen.filter((i) => !readOnly.has(i.vault_id)).map((i) => i.id);
  const skipped = chosen.length - ids.length;
  const tags = [...new Set(chosen.flatMap((i) => i.tags))].sort();
  const count = chosen.length;
  // One button: unfavorite when every chosen item is a favorite already.
  const favorite = !chosen.every((i) => i.favorite);
  const run = (op: BatchOp) =>
    batch.mutateAsync({ ids, op }).then((changed) => {
      toast.success(plural(changed, { one: "# item changed", other: "# items changed" }));
      selection.clear();
    }, toastError);
  const moveToTrash = () =>
    batch.mutateAsync({ ids, op: "trash" }).then((changed) => {
      toast(plural(changed, { one: "# item moved to trash", other: "# items moved to trash" }), {
        action: {
          label: t`Undo`,
          onClick: () => batch.mutateAsync({ ids, op: "restore" }).catch(toastError),
        },
        duration: 8000,
      });
      selection.clear();
    }, toastError);
  return { ids, skipped, tags, count, favorite, run, moveToTrash };
}
