import { useMemo } from "react";
import { ITEM_KINDS } from "@/lib/backend";
import { useItemList } from "../api/items";
import { ALL_ITEMS, type ItemsSearch } from "../types/search";

/** Live items (all vaults, and the filtered vault's), their tags, per-kind counts and logins
 * holding a passkey. */
export function useSidebarCounts(search: ItemsSearch) {
  const { vault } = search;
  const { data: every = [] } = useItemList(ALL_ITEMS);
  const all = useMemo(() => every.filter((i) => !i.trashed), [every]);
  const items = useMemo(() => all.filter((i) => !vault || i.vault_id === vault), [all, vault]);
  const { tags, kinds, passkeys } = useMemo(() => {
    const kinds = new Map<string, number>();
    let passkeys = 0;
    for (const item of items) {
      kinds.set(item.kind, (kinds.get(item.kind) ?? 0) + 1);
      if (item.has_passkey) passkeys += 1;
    }
    return { tags: [...new Set(items.flatMap((i) => i.tags))].sort(), kinds, passkeys };
  }, [items]);
  // Kinds without items are noise; the filtered one stays so it can be seen and left.
  const shownKinds = ITEM_KINDS.filter((kind) => kinds.has(kind) || search.kind === kind);
  const showPasskeys = passkeys > 0 || search.view === "passkeys";
  return { all, items, tags, kinds, shownKinds, passkeys, showPasskeys };
}
