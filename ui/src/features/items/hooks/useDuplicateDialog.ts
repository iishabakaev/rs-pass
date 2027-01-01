import { useLingui } from "@lingui/react/macro";
import { type ItemDetail, itemKey } from "@/lib/backend";
import { useDuplicateItem } from "../api/items";

/** Closing resets the error; a done copy closes the dialog, then `onDone(new id)`. */
export function useDuplicateDialog(
  item: ItemDetail,
  onOpenChange: (open: boolean) => void,
  onDone: (id: string) => void,
) {
  const { t } = useLingui();
  const duplicate = useDuplicateItem();
  const title = t`Copy of ${item.title}`;
  return {
    title,
    error: duplicate.error,
    pending: duplicate.isPending,
    changeOpen: (next: boolean) => {
      if (!next) duplicate.reset();
      onOpenChange(next);
    },
    confirm: () =>
      duplicate.mutateAsync({ id: item.id, title }).then(
        (id) => {
          onOpenChange(false);
          onDone(itemKey(item.vault_id, id));
        },
        () => undefined,
      ),
  };
}
