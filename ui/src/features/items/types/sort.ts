import type { ItemSummary } from "@/lib/backend";
import type { ItemSort } from "../stores/list-prefs";

/** Rows in the "Recently used" section. */
export const RECENT_COUNT = 5;

/** Unix ms; never set sorts last. */
const newestFirst = (a: number | null, b: number | null) => (b ?? -1) - (a ?? -1);

/** `items` come sorted by title from Rust; other orders keep title order among equals. */
export function sortItems(items: ItemSummary[], sort: ItemSort): ItemSummary[] {
  switch (sort) {
    case "title":
      return items;
    case "recent":
      return items.toSorted((a, b) => newestFirst(a.last_used, b.last_used));
    case "modified":
      return items.toSorted((a, b) => newestFirst(a.modified, b.modified));
    case "created":
      return items.toSorted((a, b) => newestFirst(a.created, b.created));
  }
}

/** Last copied or revealed on this device, newest first. */
export function recentItems(items: ItemSummary[]): ItemSummary[] {
  return items
    .filter((i) => i.last_used)
    .toSorted((a, b) => newestFirst(a.last_used, b.last_used))
    .slice(0, RECENT_COUNT);
}
