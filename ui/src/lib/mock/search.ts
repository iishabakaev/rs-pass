import { type ItemFilter, itemKey } from "../backend";
import { matchesFilter } from "./items";
import type { StoredItem } from "./state";

/** `word` appears in `text` in order, not necessarily together. */
function fuzzy(word: string, text: string): boolean {
  let at = 0;
  for (const c of word) {
    at = text.indexOf(c, at) + 1;
    if (at === 0) return false;
  }
  return true;
}

const str = (value: unknown): string => (typeof value === "string" ? value : "");

/** The index-tier text Rust `Vault::search` matches, in lower case. */
function haystack(item: StoredItem): string {
  const { fields } = item;
  const urls = Array.isArray(fields.urls) ? fields.urls : [];
  const last4 =
    item.kind === "card" ? (item.secrets.number?.replace(/\D/g, "").slice(-4) ?? "") : "";
  const address = item.kind === "openbao_credential" ? str(fields.address) : "";
  return [
    item.title,
    str(fields.username),
    ...urls,
    ...item.tags,
    str(fields.brand),
    last4,
    address,
  ]
    .join(" ")
    .toLowerCase();
}

/** Like Rust `Vault::search`: every word matches the {@link haystack}; `null` otherwise.
 * Higher is better: title prefix, then title, then other text, then fuzzy. */
function score(item: StoredItem, words: string[]): number | null {
  const title = item.title.toLowerCase();
  const text = haystack(item);
  let total = 0;
  for (const word of words) {
    const points = title.startsWith(word)
      ? 4
      : title.includes(word)
        ? 3
        : text.includes(word)
          ? 2
          : fuzzy(word, text)
            ? 1
            : 0;
    if (points === 0) return null;
    total += points;
  }
  return total;
}

/** Stand-in for `item_search`: ids of `items` in `filter` matching `query`, best first. */
export function searchItems(
  items: Iterable<StoredItem>,
  query: string,
  filter: ItemFilter,
  limit: number | null,
): string[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  return [...items]
    .filter((i) => matchesFilter(i, filter))
    .flatMap((item) => {
      const points = words.length ? score(item, words) : 0;
      return points === null ? [] : [{ item, points }];
    })
    .sort((a, b) => b.points - a.points || a.item.title.localeCompare(b.item.title))
    .slice(0, limit ?? undefined)
    .map(({ item }) => itemKey(item.vault, item.id));
}
