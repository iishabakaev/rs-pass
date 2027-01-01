import { useMemo } from "react";
import { useItemList } from "../api/items";
import { useListPrefs } from "../stores/list-prefs";
import { ALL_ITEMS, type ItemsSearch, matchesSearch, searchToFilter } from "../types/search";
import { recentItems, sortItems } from "../types/sort";
import { useItemSearch } from "./useItemSearch";

/** Rows to show: search ranking wins over the chosen sort; "Recently used" only in All items
 * without a search. */
export function useItemListView(search: ItemsSearch) {
  const { sort, recentSection } = useListPrefs();
  // Search runs per trash/active scope; ids outside the view's other filters
  // drop out when mapped onto `items`.
  const filter = searchToFilter(search);
  const { data: all, isPending, error } = useItemList(ALL_ITEMS);
  const { view, kind, tag, vault } = search;
  const items = useMemo(
    () => (all ?? []).filter((i) => matchesSearch(i, { view, kind, tag, vault })),
    [all, view, kind, tag, vault],
  );
  const { found, error: searchError } = useItemSearch(items, search.q ?? "", filter);
  const query = Boolean(search.q?.trim());
  const allItems = !search.view && !search.kind && !search.tag;
  const sorted = useMemo(() => sortItems(items, sort), [items, sort]);
  const recent = useMemo(
    () => (allItems && !query && recentSection && sort !== "recent" ? recentItems(items) : []),
    [allItems, query, recentSection, sort, items],
  );
  // Until a search answers, the rows shown before stay.
  return {
    items: found ?? sorted,
    recent,
    isPending: isPending || (query && !found && !searchError),
    error: error ?? searchError,
    allItems,
  };
}
