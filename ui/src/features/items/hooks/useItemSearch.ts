import { useMemo } from "react";
import type { ItemFilter, ItemSummary } from "@/lib/backend";
import { useItemSearchIds } from "../api/items";
import { useDebouncedValue } from "./useDebouncedValue";

const DEBOUNCE_MS = 100;

/**
 * Rows of `items` (the list for `filter`) matching `query`, best first, ranked in Rust over the
 * index tier and asked once typing pauses. `null` without a query, and until the first answer
 * of a search arrives. A retained answer can keep a list visible while typing, but a shortcut
 * that immediately copies a secret must wait for results for the text currently in the input.
 */
export function useItemSearch(
  items: ItemSummary[],
  query: string,
  filter: ItemFilter,
  limit: number | null = null,
) {
  const typed = query.trim();
  const settled = useDebouncedValue(typed, DEBOUNCE_MS);
  const search = useItemSearchIds(typed ? settled : "", filter, limit);
  const ids = search.data;
  const byId = useMemo(() => new Map(items.map((i) => [i.id, i])), [items]);
  const found = useMemo(() => ids?.flatMap((id) => byId.get(id) ?? []), [ids, byId]);
  const current = typed === settled && !search.isPlaceholderData;
  return {
    found: typed ? (found ?? null) : null,
    pending: !!typed && (!current || search.isPending),
    error: typed && current ? search.error : null,
  };
}
