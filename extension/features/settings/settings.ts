import { browser } from "wxt/browser";

/** Extension options in `storage.local` (this browser profile; no secrets). */
export interface Settings {
  /** After filling a login that has a one-time code and no code field: desktop clipboard. */
  copyTotpAfterFill: boolean;
}

const KEY = "settings";
export const DEFAULT_SETTINGS: Settings = { copyTotpAfterFill: true };

export async function loadSettings(): Promise<Settings> {
  const stored = (await browser.storage.local.get(KEY))[KEY] as Partial<Settings> | undefined;
  return { ...DEFAULT_SETTINGS, ...stored };
}

export async function saveSettings(patch: Partial<Settings>): Promise<void> {
  await browser.storage.local.set({ [KEY]: { ...(await loadSettings()), ...patch } });
}
