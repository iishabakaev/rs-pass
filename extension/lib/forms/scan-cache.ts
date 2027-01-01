import { type Scan, scanScope, scopeOf } from "./detect";

/** Upper bound for a reused scan: covers styles that hide or show fields (not observed). */
export const SCAN_TTL_MS = 3_000;

/** Changes that can move a field in or out of detection. */
const WATCHED = {
  childList: true,
  subtree: true,
  attributes: true,
  attributeFilter: [
    "type",
    "autocomplete",
    "name",
    "id",
    "disabled",
    "readonly",
    "hidden",
    "aria-hidden",
  ],
};

interface Entry {
  scan: Scan;
  at: number;
}

/**
 * Field scans per form (or document), reused while focus moves through the same form: one scan
 * instead of one per focus. A scope's entry is dropped on a watched DOM change in it, after
 * `SCAN_TTL_MS`, and when the focused input was not usable at scan time (shown since).
 */
export class ScanCache {
  #entries = new WeakMap<ParentNode, Entry>();
  #watched = new WeakSet<ParentNode>();
  #now: () => number;

  constructor(now: () => number = () => performance.now()) {
    this.#now = now;
  }

  for(el: HTMLInputElement): Scan {
    const scope = scopeOf(el);
    const hit = this.#entries.get(scope);
    if (hit?.scan.inputs.has(el) && this.#now() - hit.at < SCAN_TTL_MS) return hit.scan;
    const scan = scanScope(scope);
    this.#entries.set(scope, { scan, at: this.#now() });
    this.#watch(scope);
    return scan;
  }

  #watch(scope: ParentNode): void {
    if (this.#watched.has(scope)) return;
    this.#watched.add(scope);
    new MutationObserver(() => this.#entries.delete(scope)).observe(scope as Node, WATCHED);
  }
}
