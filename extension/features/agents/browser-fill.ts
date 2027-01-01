import { BridgeError, type NativeClient } from "@/lib/bridge/native-client";
import { type AgentFillEvent, agentFillEvent, type BrowserFillStatus } from "@/lib/bridge/protocol";
import type { TabFillDeps, WebTab } from "@/lib/bridge/tab-fill";

interface Deps extends Pick<TabFillDeps, "deliverFill" | "locate"> {
  client: Pick<NativeClient, "request">;
  activeTab: () => Promise<{ id?: number; url?: string } | undefined>;
  safari?: boolean;
}

const LIFETIME_MS = 150_000;
const MAX_PENDING = 16;
const sameTab = (tab: { id?: number; url?: string } | undefined, expected: WebTab): boolean =>
  tab?.id === expected.id && tab?.url === expected.url;

/** An event never reaches runtime messaging; only the native connection can start a fill. */
export class AgentBrowserFill {
  #deps: Deps;
  #seen = new Map<string, number>();
  #now: () => number;

  constructor(deps: Deps, now: () => number = Date.now) {
    this.#deps = deps;
    this.#now = now;
  }

  async fill(request: AgentFillEvent, poll?: { deadline: number; tabId: number }): Promise<void> {
    const now = this.#now();
    for (const [ticket, expires] of this.#seen) if (expires <= now) this.#seen.delete(ticket);
    if (this.#seen.has(request.ticket) || this.#seen.size >= MAX_PENDING) return;
    const expires = Math.min(poll?.deadline ?? Infinity, now + LIFETIME_MS);
    if (expires <= now) return;
    this.#seen.set(request.ticket, now + LIFETIME_MS);
    const attempted = await this.#fill(request, expires, poll?.tabId);
    if (poll && !attempted) this.#seen.delete(request.ticket);
  }

  async #fill(request: AgentFillEvent, expires: number, tabId?: number): Promise<boolean> {
    const { client, activeTab, locate, deliverFill, safari } = this.#deps;
    const attempt = safari ? crypto.randomUUID() : undefined;
    let phase: "checking" | "claiming" | "ready" | "delivering" = "checking";
    let status: BrowserFillStatus;
    try {
      const tab = await activeTab();
      if (typeof tab?.id !== "number" || tab.url !== request.url) return false;
      if (tabId !== undefined && tab.id !== tabId) return false;
      const top = { id: tab.id, url: tab.url };
      const target = {
        id: tab.id,
        url: request.frame?.url ?? tab.url,
        frameId: request.frame?.id ?? 0,
      };
      const located = async () =>
        (await locate(top, request.frame?.id)).some(
          (f) => f.frameId === target.frameId && sameTab(f, target),
        );
      if (!(await located())) return false;
      if (this.#now() >= expires || !sameTab(await activeTab(), top)) return false;
      phase = "claiming";
      const credentials = await (attempt
        ? client.request("safari_fill_claim", { ...request, attempt })
        : client.request("browser_fill_claim", request));
      phase = "ready";
      const frameStillPresent = !request.frame || (await located());
      if (!frameStillPresent || this.#now() >= expires || !sameTab(await activeTab(), top)) {
        status = "not_filled";
      } else {
        phase = "delivering";
        const result = await deliverFill(target, credentials, undefined, true);
        status = result.filled ? "filled" : "not_filled";
      }
    } catch (error) {
      if (phase === "checking") return false;
      const refused =
        error instanceof BridgeError &&
        !["timeout", "desktop_not_running", "host_missing", "internal"].includes(error.code);
      status = phase === "ready" || (phase === "claiming" && refused) ? "not_filled" : "unknown";
    }
    const { ticket } = request;
    await (attempt
      ? client.request("safari_fill_done", { ticket, attempt, status })
      : client.request("browser_fill_done", { ticket, status })
    ).catch(() => {
      // Never retry: the desktop may have received completion before the connection failed.
    });
    return true;
  }
}

/** Safari native messaging opens a fresh connection for each poll, claim and acknowledgement. */
export function safariFillPoll(deps: Deps, fill: AgentBrowserFill): () => Promise<void> {
  let polling = false;
  return async () => {
    if (polling) return;
    polling = true;
    try {
      const tab = await deps.activeTab();
      const url = tab?.url;
      if (typeof tab?.id !== "number" || !url || !/^https?:\/\//.test(url)) return;
      const started = Date.now();
      const pending = await deps.client.request("safari_fill_poll", { url });
      if (!Array.isArray(pending) || pending.length > MAX_PENDING) return;
      for (const entry of pending) {
        if (!entry || typeof entry !== "object" || entry.url !== url) continue;
        const { remaining_ms: remaining } = entry;
        if (!Number.isSafeInteger(remaining) || remaining <= 0 || remaining > LIFETIME_MS) continue;
        const request = agentFillEvent(entry);
        if (request) void fill.fill(request, { deadline: started + remaining, tabId: tab.id });
      }
    } catch {
      // A later poll can discover an unclaimed request. Claims are never retried.
    } finally {
      polling = false;
    }
  };
}
