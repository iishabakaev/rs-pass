import { type Backend, BackendError } from "../backend";
import { getItem, removeItem, snapshot, toSummary, touch } from "./items";
import type { MockState, StoredItem } from "./state";

type ItemToolCommands = Pick<
  Backend,
  | "itemOpenUrl"
  | "itemOpenLink"
  | "itemDuplicate"
  | "itemBatch"
  | "itemPurgeMany"
  | "itemMoveMany"
  | "itemPasskeyDelete"
>;

const SAFE_LINK = /^(https?:|mailto:)/i;

function webUrls(item: StoredItem): string[] {
  const urls = item.fields.urls;
  if (item.kind !== "login" || !Array.isArray(urls)) return [];
  return urls.map((u) => (u.includes("://") ? u : `https://${u}`));
}

/** Like Rust `commands::items::open` / `bulk`: URLs from the stored item, batches all or nothing;
 * a passkey deletion is an edit (the version before goes to history). */
export function itemToolCommands(
  state: MockState,
  writable: (vault: string) => void,
): ItemToolCommands {
  const unlocked = () => {
    if (!state.unlocked) throw new BackendError("locked");
    return state;
  };
  const open = (url: string) => {
    window.open(url, "_blank", "noopener");
    return null;
  };
  const items = (ids: string[]) => {
    const found = ids.map((id) => getItem(unlocked(), id));
    for (const item of found) writable(item.vault);
    return found;
  };
  return {
    itemOpenUrl: async (id, target) => {
      const urls = webUrls(getItem(unlocked(), id)).filter((u) => /^https?:\/\//.test(u));
      const url = typeof target === "object" ? urls[target.url] : urls[0];
      if (!url) throw new BackendError("not_found");
      if (target !== "change_password") return open(url);
      const site = new URL(url);
      return open(`https://${site.host}/.well-known/change-password`);
    },
    itemOpenLink: async (id, url) => {
      const notes = getItem(unlocked(), id).notes;
      const bare = url.replace(/^(http:\/\/|mailto:)/, "");
      if (!SAFE_LINK.test(url) || !(notes.includes(url) || notes.includes(bare)))
        throw new BackendError("invalid_input");
      return open(url);
    },
    itemDuplicate: async (id, title) => {
      const [source] = items([id]);
      if (!source || !title.trim()) throw new BackendError("invalid_input");
      const copy = structuredClone(source);
      const now = new Date().toISOString();
      Object.assign(copy, {
        id: crypto.randomUUID(),
        title: title.trim(),
        created: now,
        modified: now,
        trashed_at: null,
        history: [],
        passkeys: [],
      });
      state.items.set(copy.id, copy);
      return copy.id;
    },
    itemBatch: async (ids, op) => {
      let changed = 0;
      for (const item of items(ids)) {
        const before = JSON.stringify(toSummary(item));
        if (op === "trash") item.trashed_at ??= new Date().toISOString();
        else if (op === "restore") item.trashed_at = null;
        else if (op.set_favorite !== undefined) item.favorite = op.set_favorite;
        else if (op.add_tag?.trim()) item.tags = [...new Set([...item.tags, op.add_tag.trim()])];
        else if (op.remove_tag !== undefined) {
          const tag = op.remove_tag.trim();
          item.tags = item.tags.filter((t) => t !== tag);
        }
        if (JSON.stringify(toSummary(item)) !== before) {
          touch(item);
          item.modified = new Date().toISOString();
          changed += 1;
        }
      }
      return changed;
    },
    itemPurgeMany: async (ids) => {
      const trashed = items(ids).filter((item) => item.trashed_at !== null);
      for (const item of trashed) removeItem(state, item);
      return trashed.length;
    },
    itemPasskeyDelete: async (id, credentialId) => {
      const [item] = items([id]);
      const passkeys = item?.passkeys ?? [];
      if (!item || !passkeys.some((p) => p.credential_id === credentialId))
        throw new BackendError("not_found");
      snapshot(item);
      item.passkeys = passkeys.filter((p) => p.credential_id !== credentialId);
      item.modified = new Date().toISOString();
      return null;
    },
    itemMoveMany: async (ids, target) => {
      writable(target);
      const selected = items(ids);
      for (const item of selected) {
        if (
          item.vault !== target &&
          [...state.items.values()].some((i) => i.id === item.id && i.vault === target)
        )
          throw new BackendError("already_initialized");
        item.vault = target;
      }
      return selected.map((item) => item.id);
    },
  };
}
