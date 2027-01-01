import type { QueryClient } from "@tanstack/react-query";
import { type ItemSummary, type ItemUse, itemKey } from "./backend";

/** Cached item lists of every filter (`features/items/api/items.ts`); their `last_used` feeds
 * "Recently used". */
const LISTS = { queryKey: ["items", "list"] };

/** After a copy or reveal (Rust records the use): patches the cached lists, no refetch. */
export function markUsed(client: QueryClient, id: string): void {
  const at = Date.now();
  client.setQueriesData<ItemSummary[]>(LISTS, (items) =>
    items?.map((i) => (itemKey(i.vault_id, i.id) === id ? { ...i, last_used: at } : i)),
  );
}

/** This device's last uses as Rust keeps them (Quick Access hid): replaces `last_used` in the
 * cached lists, no refetch. */
export function setLastUsed(client: QueryClient, used: ItemUse[]): void {
  const at = new Map(used.map((u) => [u.id, u.at]));
  client.setQueriesData<ItemSummary[]>(LISTS, (items) =>
    items?.map((i) => {
      const last = at.get(itemKey(i.vault_id, i.id)) ?? null;
      return last === i.last_used ? i : { ...i, last_used: last };
    }),
  );
}
