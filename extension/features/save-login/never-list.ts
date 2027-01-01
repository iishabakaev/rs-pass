import { browser } from "wxt/browser";

/** Sites (origins) where the user chose "Never" for saving logins; local, not synced. */
const KEY = "rs-pass.never-save";

async function read(): Promise<string[]> {
  const stored = (await browser.storage.local.get(KEY))[KEY];
  return Array.isArray(stored) ? stored.filter((o): o is string => typeof o === "string") : [];
}

export async function isNeverSave(origin: string): Promise<boolean> {
  return (await read()).includes(origin);
}

export async function addNeverSave(origin: string): Promise<void> {
  const all = await read();
  if (!all.includes(origin)) await browser.storage.local.set({ [KEY]: [...all, origin] });
}
