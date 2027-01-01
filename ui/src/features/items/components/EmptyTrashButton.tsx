import { Trans } from "@lingui/react/macro";
import { Button } from "@/components/ui/button";
import { useVaultList, writable } from "@/lib/vaults";
import { useItemList } from "../api/items";
import { ALL_ITEMS, type ItemsSearch, matchesSearch } from "../types/search";
import { PurgeItemsDialog } from "./PurgeItemsDialog";

/** "Empty trash…" of the Trash view: every trashed item of its vaults, search ignored;
 * read-only vaults keep theirs. Hidden while nothing can go. */
export function EmptyTrashButton({ search }: { search: ItemsSearch }) {
  const { data: all = [] } = useItemList(ALL_ITEMS);
  const items = all.filter((i) => matchesSearch(i, { view: "trash", vault: search.vault }));
  const readOnly = new Set(
    useVaultList()
      .filter((v) => !writable(v))
      .map((v) => v.id),
  );
  const ids = items.filter((i) => !readOnly.has(i.vault_id)).map((i) => i.id);
  if (ids.length === 0) return null;
  return (
    <PurgeItemsDialog
      ids={ids}
      trigger={
        <Button variant="outline" className="text-destructive max-md:min-h-11">
          <Trans>Empty trash…</Trans>
        </Button>
      }
    />
  );
}
