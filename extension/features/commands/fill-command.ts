import type { FillField, OpenMenuMessage } from "@/lib/bridge/internal";
import { BridgeError } from "@/lib/bridge/native-client";
import type { Suggestion } from "@/lib/bridge/protocol";
import { preferRecent } from "@/lib/bridge/recent-items";
import {
  type FillTarget,
  fillTab,
  prepareTarget,
  ready,
  type TabFillDeps,
} from "@/lib/bridge/tab-fill";

export interface CommandDeps extends TabFillDeps {
  setPaired: (paired: boolean) => Promise<void>;
  /** Sends to the tab's top-frame content script; `undefined` if there is none. */
  sendToTab: (tabId: number, msg: unknown) => Promise<unknown>;
}

const fits = (s: Suggestion, role?: FillField) =>
  s.match !== null && (role === "totp" ? s.has_totp : role === "password" ? s.has_password : true);

/**
 * Shortcut or context-menu fill into `target`. The item filled last in this tab, or the only
 * match, is filled at once; otherwise the inline menu opens on the focused field to choose (top
 * frame only); no menu = the first match. Same desktop URL check and frame origin recheck as a
 * popup fill.
 */
export async function runFill(
  deps: CommandDeps,
  target: FillTarget,
  role?: FillField,
): Promise<void> {
  try {
    const bound = await prepareTarget(deps, target, role);
    if (!bound || !(await ready(deps, bound, role))) return;
    const res = (await deps.client.request("suggest", { url: target.url })) as {
      unlocked: boolean;
      items: Suggestion[];
    };
    const recent = (await deps.recent?.get(target.id)) ?? null;
    const items = preferRecent(
      res.items.filter((s) => fits(s, role)),
      recent,
    );
    const first = items[0];
    const selection =
      first?.vault && first.revision ? { vault: first.vault, revision: first.revision } : undefined;
    if (res.unlocked && first && (first.id === recent || items.length === 1)) {
      await fillTab(deps, bound, first.id, role, selection);
      return;
    }
    if (!bound.ticket || !(await ready(deps, bound, role))) return;
    if (target.frameId === 0) {
      const open: OpenMenuMessage = {
        type: "open-menu",
        role,
        url: bound.url,
        ticket: bound.ticket,
      };
      const reply = (await deps.sendToTab(target.id, open)) as { opened?: boolean } | undefined;
      if (reply?.opened) return;
    }
    if (!res.unlocked) await deps.client.request("open_app", {});
    else if (first) await fillTab(deps, bound, first.id, role, selection);
  } catch (err) {
    if (err instanceof BridgeError && err.code === "not_paired") await deps.setPaired(false);
    if (err instanceof BridgeError && err.code === "locked") {
      await deps.client.request("open_app", {}).catch(() => {});
    }
  }
}
