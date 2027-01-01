/**
 * The pairing token the desktop issued to this installation (docs/tech/browser-extension.md §
 * Pairing). Kept in the background's IndexedDB: unlike `storage.local`, content scripts can't
 * read it.
 */
export interface PairTokenStore {
  load(): Promise<string | null>;
  save(token: string): Promise<void>;
  clear(): Promise<void>;
}

const DB = "rs-pass";
const STORE = "pairing";
const KEY = "token";

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function run<T>(mode: IDBTransactionMode, op: (s: IDBObjectStore) => IDBRequest<T>) {
  const db = await open();
  try {
    return await new Promise<T>((resolve, reject) => {
      const req = op(db.transaction(STORE, mode).objectStore(STORE));
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

export const indexedDbPairToken: PairTokenStore = {
  load: async () => {
    const value = await run("readonly", (s) => s.get(KEY));
    return typeof value === "string" ? value : null;
  },
  save: async (token) => {
    await run("readwrite", (s) => s.put(token, KEY));
  },
  clear: async () => {
    await run("readwrite", (s) => s.delete(KEY));
  },
};
