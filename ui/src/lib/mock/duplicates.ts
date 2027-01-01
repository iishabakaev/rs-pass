import { type Backend, BackendError, itemKey, type PasskeySummary } from "../backend";
import { getItem, toSummary, touch } from "./items";
import type { MockState, StoredItem } from "./state";

type DuplicateCommands = Pick<Backend, "itemDuplicates" | "itemDuplicatesResolve">;

/** As Rust `identical::content`: type, title and every field; tags, favorite, times, passkeys
 * and history left out. */
const content = (i: StoredItem) =>
  JSON.stringify([i.vault, i.kind, i.title, i.notes, i.fields, i.secrets, i.custom]);

const newestFirst = (a: StoredItem, b: StoredItem) =>
  b.modified.localeCompare(a.modified) || a.id.localeCompare(b.id);

function groupsOf(items: StoredItem[]): StoredItem[][] {
  const same = new Map<string, StoredItem[]>();
  for (const item of items.filter((i) => i.trashed_at === null)) {
    const key = content(item);
    same.set(key, [...(same.get(key) ?? []), item]);
  }
  return [...same.values()]
    .filter((g) => g.length > 1)
    .map((g) => g.sort(newestFirst))
    .sort((a, b) => (a[0]?.title ?? "").localeCompare(b[0]?.title ?? ""));
}

function absorb(keeper: StoredItem, other: StoredItem) {
  keeper.tags = [...new Set([...keeper.tags, ...other.tags])];
  keeper.favorite ||= other.favorite;
  const held = new Set((keeper.passkeys ?? []).map((p) => p.credential_id));
  const added: PasskeySummary[] = (other.passkeys ?? []).filter((p) => !held.has(p.credential_id));
  if (added.length) keeper.passkeys = [...(keeper.passkeys ?? []), ...added];
}

/** Like Rust `commands::items::duplicates`: groups per vault, the newest kept, read-only vaults
 * skipped and counted. */
export function duplicateCommands(
  state: MockState,
  writable: (vault: string) => void,
): DuplicateCommands {
  const unlocked = () => {
    if (!state.unlocked) throw new BackendError("locked");
    return state;
  };
  return {
    itemDuplicates: async () =>
      groupsOf([...unlocked().items.values()]).map((g) => ({
        vault_id: g[0]?.vault ?? "",
        items: g.map((i) => toSummary(i)),
      })),
    itemDuplicatesResolve: async (groups) => {
      const trashed: string[] = [];
      let readOnly = 0;
      for (const ids of groups) {
        const items = ids.map((id) => getItem(unlocked(), id));
        if (items.some((item) => item.vault !== items[0]?.vault))
          throw new BackendError("invalid_input");
        const active = items.filter((i) => i.trashed_at === null);
        const [keeper, ...rest] = active.sort(newestFirst);
        if (!keeper) continue;
        try {
          writable(keeper.vault);
        } catch {
          readOnly += 1;
          continue;
        }
        const now = new Date().toISOString();
        for (const other of rest.filter((i) => content(i) === content(keeper))) {
          absorb(keeper, other);
          other.trashed_at = now;
          touch(other);
          trashed.push(itemKey(other.vault, other.id));
        }
        touch(keeper);
        keeper.modified = now;
      }
      return { trashed, read_only: readOnly };
    },
  };
}
