import { useMemo } from "react";
import { useItemList } from "@/features/items/api/items";
import { useItemSearch } from "@/features/items/hooks/useItemSearch";
import { ALL_ITEMS } from "@/features/items/types/search";
import type { ItemFilter, ItemSummary } from "@/lib/backend";

const LIMIT = 50;
const ACTIVE: ItemFilter = {};

/** Recently used first without a query (then by title); search matches with one. */
export function useQuickResults(query: string) {
  const { data, isPending, error } = useItemList(ALL_ITEMS);
  const items = useMemo(
    () =>
      (data ?? [])
        .filter((i) => !i.trashed)
        .sort(
          (a, b) => (b.last_used ?? -1) - (a.last_used ?? -1) || a.title.localeCompare(b.title),
        ),
    [data],
  );
  const search = useItemSearch(items, query, ACTIVE, LIMIT);
  const pending = isPending || search.pending;
  const failure = error ?? search.error;
  const results: ItemSummary[] = query.trim() ? (search.found ?? []) : items.slice(0, LIMIT);
  return { results: pending || failure ? [] : results, pending, error: failure };
}
