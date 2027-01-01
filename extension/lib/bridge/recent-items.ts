/**
 * The item last filled in a tab, for a short while: on a username-first sign-in the password
 * page offers it first. Only reorders what the desktop matched for the page; holds no secret.
 */

export const RECENT_ITEM_MS = 2 * 60_000;

/** `storage.session` (memory only, survives a service worker restart) or a fake. */
export interface SessionArea {
  get(key: string): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(key: string): Promise<void>;
}

interface Entry {
  id: string;
  at: number;
}

const keyOf = (tabId: number) => `recent-item:${tabId}`;

export class RecentItems {
  #area: SessionArea;
  #now: () => number;

  constructor(area: SessionArea, now: () => number = Date.now) {
    this.#area = area;
    this.#now = now;
  }

  async remember(tabId: number, id: string): Promise<void> {
    await this.#area.set({ [keyOf(tabId)]: { id, at: this.#now() } satisfies Entry });
  }

  async get(tabId: number): Promise<string | null> {
    const entry = (await this.#area.get(keyOf(tabId)))[keyOf(tabId)] as Entry | undefined;
    if (!entry || typeof entry.id !== "string") return null;
    if (this.#now() - entry.at > RECENT_ITEM_MS) {
      await this.forget(tabId);
      return null;
    }
    return entry.id;
  }

  async forget(tabId: number): Promise<void> {
    await this.#area.remove(keyOf(tabId));
  }
}

/** `items` with the one whose id is `id` moved to the front. */
export function preferRecent<T extends { id: string }>(items: T[], id: string | null): T[] {
  const index = id === null ? -1 : items.findIndex((i) => i.id === id);
  if (index <= 0) return items;
  return [items[index] as T, ...items.slice(0, index), ...items.slice(index + 1)];
}

/** In-memory `SessionArea` where `storage.session` is missing. */
export function memoryArea(): SessionArea {
  const map = new Map<string, unknown>();
  return {
    get: async (key) => (map.has(key) ? { [key]: map.get(key) } : {}),
    set: async (items) => {
      for (const [k, v] of Object.entries(items)) map.set(k, v);
    },
    remove: async (key) => {
      map.delete(key);
    },
  };
}
