import { browser } from "wxt/browser";

/** Only `{ paired: true }` is ever stored, in session (memory) storage. */
export async function setPaired(paired: boolean): Promise<void> {
  if (paired) await browser.storage.session.set({ paired: true });
  else await browser.storage.session.remove("paired");
}
