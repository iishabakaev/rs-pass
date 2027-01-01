import type { LocateLoginMessage, LoginFrameClaim } from "./internal";
import { type SenderInfo, webOrigin } from "./sender-policy";
import type { FillTarget, WebTab } from "./tab-fill";

interface Pending {
  tabId: number;
  selectedId?: number;
  all: boolean;
  found: FillTarget[];
  topClaimed: () => void;
}

export interface LocatorTiming {
  /** Wait for claims after every frame got the question (claims are separate messages). */
  graceMs: number;
  /** Upper bound for one search. */
  capMs: number;
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/**
 * Finds the frames of a tab that hold a login form. The browser gives the background no frame
 * list without the `webNavigation` permission, so it asks every frame and each frame with a form
 * claims by its own message: frame id and URL come from the sender, never from a message.
 */
export class FrameLocator {
  #pending = new Map<string, Pending>();
  #broadcast: (tabId: number, msg: LocateLoginMessage) => Promise<unknown>;
  #extensionId: string;
  #timing: LocatorTiming;

  constructor(
    broadcast: (tabId: number, msg: LocateLoginMessage) => Promise<unknown>,
    extensionId: string,
    timing: LocatorTiming = { graceMs: 100, capMs: 1000 },
  ) {
    this.#broadcast = broadcast;
    this.#extensionId = extensionId;
    this.#timing = timing;
  }

  /** Default: prefer the top frame. A selected ID returns only that frame, without fallback. */
  async locate(tab: WebTab, selectedId?: number, all = false): Promise<FillTarget[]> {
    const nonce = crypto.randomUUID();
    const found: FillTarget[] = [];
    let topClaimed = () => {};
    const top = new Promise<void>((r) => {
      topClaimed = r;
    });
    this.#pending.set(nonce, { tabId: tab.id, selectedId, all, found, topClaimed });
    try {
      const asked = this.#broadcast(tab.id, { type: "locate-login", nonce })
        .catch(() => undefined)
        .then(() => sleep(this.#timing.graceMs));
      await Promise.race([top, asked, sleep(this.#timing.capMs)]);
    } finally {
      this.#pending.delete(nonce);
    }
    if (all) return found.sort((a, b) => a.frameId - b.frameId);
    if (selectedId !== undefined) return [...found];
    const first = found.find((f) => f.frameId === 0);
    return first ? [first] : [...found];
  }

  /** Records a frame's claim; ignored unless it answers a running search in that tab. */
  claim(msg: LoginFrameClaim, sender: SenderInfo): void {
    const p = this.#pending.get(msg.nonce);
    const { frameId, url } = sender;
    if (!p || sender.id !== this.#extensionId || sender.tab?.id !== p.tabId) return;
    if (typeof frameId !== "number" || !Number.isSafeInteger(frameId) || frameId < 0 || !url)
      return;
    const origin = webOrigin(url);
    if (!origin || (sender.origin !== undefined && sender.origin !== origin)) return;
    if (p.selectedId !== undefined && frameId !== p.selectedId) return;
    if (p.found.some((f) => f.frameId === frameId)) return;
    p.found.push({ id: p.tabId, frameId, url });
    if (!p.all && (frameId === 0 || frameId === p.selectedId)) p.topClaimed();
  }
}
