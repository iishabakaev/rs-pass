/**
 * Clickjacking guard for extension UI inside a page (closed shadow root under a light-DOM host).
 * The page owns everything around the host: a choice counts only when it is real user input,
 * nothing on the host's ancestor chain is see-through or hidden, and a pointer click comes at
 * least `POINTER_DELAY_MS` after the UI appeared (no popping up under a lured click).
 * Host styles are pinned by `:host { all: initial !important; }` in each stylesheet.
 */

export const POINTER_DELAY_MS = 500;

/** Prepended to every in-page stylesheet: inner `!important` beats page CSS and `style=`. */
export const HOST_RESET_CSS = ":host { all: initial !important; }";

const shownAt = new WeakMap<Element, number>();

/** Call right after `host` is attached. */
export function markShown(host: Element, now = performance.now()): void {
  shownAt.set(host, now);
}

function hidden(host: Element): boolean {
  const win = host.ownerDocument.defaultView;
  if (!win) return true;
  const own = win.getComputedStyle(host);
  if (own.display === "none" || own.visibility === "hidden" || own.visibility === "collapse") {
    return true;
  }
  for (let el: Element | null = host; el; el = el.parentElement) {
    if (Number.parseFloat(win.getComputedStyle(el).opacity) < 1) return true;
  }
  return false;
}

/** Whether `e` on UI under `host` is a deliberate user action. */
export function isGenuineInput(e: Event, host: Element, now = performance.now()): boolean {
  if (!e.isTrusted || !host.isConnected || hidden(host)) return false;
  // `detail` 0 = click synthesized from Enter/Space on a focused button.
  const pointer = e.type === "click" && (e as MouseEvent).detail > 0;
  return !pointer || now - (shownAt.get(host) ?? now) >= POINTER_DELAY_MS;
}
