/**
 * Last value the user entered per field: typed (trusted `input`, `save-login/capture.ts`) or
 * chosen in rs-pass (generated password). The save prompt only reports such values, so a page
 * cannot set guesses and watch for it. Page scripts cannot reach the content script's realm.
 */
const entered = new WeakMap<HTMLInputElement, string>();

export function markUserValue(el: HTMLInputElement, value: string): void {
  entered.set(el, value);
}

export const userValue = (el: HTMLInputElement): string | undefined => entered.get(el);

/** One trusted entry may produce click, Enter and submit events for the same attempt. */
export function consumeUserValue(el: HTMLInputElement): boolean {
  return userValue(el) === el.value && entered.delete(el);
}
