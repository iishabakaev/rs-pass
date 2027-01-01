import { useLingui } from "@lingui/react/macro";
import { useNavigate } from "@tanstack/react-router";
import { toast } from "sonner";
import type { ItemDetail } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { useBatchItems, usePurgeItem, useRestoreItem, useTrashItem } from "../api/items";
import { useTrashShortcut } from "./useTrashShortcut";

/** Trash (with undo toast and the shortcut), restore, purge and favorite of the open item. */
export function useItemActions(item: ItemDetail, readOnly: boolean) {
  const { t } = useLingui();
  const navigate = useNavigate();
  const favorite = useBatchItems();
  const trash = useTrashItem();
  const restore = useRestoreItem();
  const purge = usePurgeItem();
  const backToList = () => navigate({ to: "/items", search: (prev) => prev });
  const moveToTrash = () => {
    const { id, title } = item;
    return trash.mutateAsync(id).then(() => {
      backToList();
      toast(t`Moved “${title}” to trash`, {
        action: { label: t`Undo`, onClick: () => restore.mutateAsync(id).catch(toastError) },
        duration: 8000,
      });
    }, toastError);
  };
  useTrashShortcut(() => void moveToTrash(), !readOnly && !item.trashed_at && !trash.isPending);

  return {
    moveToTrash,
    restoreItem: () => restore.mutateAsync(item.id).catch(toastError),
    purgeItem: () => purge.mutateAsync(item.id).then(backToList, toastError),
    toggleFavorite: () =>
      favorite.mutate(
        { ids: [item.id], op: { set_favorite: !item.favorite } },
        { onError: toastError },
      ),
    saving: favorite.isPending,
  };
}
