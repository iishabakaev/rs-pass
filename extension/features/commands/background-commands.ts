import { browser } from "wxt/browser";
import type { GenerateFillMessage } from "@/lib/bridge/internal";
import { isWebUrl } from "@/lib/bridge/sender-policy";
import type { FillTarget, WebTab } from "@/lib/bridge/tab-fill";
import { FILL_COMMAND } from "@/lib/commands";
import { createMenus, type MenusApi, menuAction } from "./context-menu";
import { type CommandDeps, runFill } from "./fill-command";

const webTab = (tab: { id?: number; url?: string } | undefined): WebTab | null =>
  tab && typeof tab.id === "number" && isWebUrl(tab.url) ? { id: tab.id, url: tab.url } : null;

/** Tab of the gesture; Safari may omit it, then the active tab (`activeTab` covers both). */
async function gestureTab(tab: { id?: number; url?: string } | undefined) {
  if (tab?.url) return webTab(tab);
  return webTab((await browser.tabs.query({ active: true, lastFocusedWindow: true }))[0]);
}

/** Frame of a right-click; `frameUrl` is set by the browser for embedded frames only. */
function menuTarget(tab: WebTab, info: { frameId?: number; frameUrl?: string }): FillTarget | null {
  const frameId = info.frameId ?? 0;
  if (frameId === 0) return { ...tab, frameId };
  return isWebUrl(info.frameUrl)
    ? { id: tab.id, url: info.frameUrl, frameId, topUrl: tab.url }
    : null;
}

/** Shortcut: the frame with the login form (top frame first), else the top frame. */
async function shortcutTarget(deps: CommandDeps, tab: WebTab): Promise<FillTarget> {
  const frame = (await deps.locate(tab))[0];
  return frame ? { ...frame, topUrl: tab.url } : { ...tab, frameId: 0 };
}

/**
 * Keyboard shortcut (`commands`) and context menu. Both are browser UI the page cannot trigger;
 * fills go through the same desktop URL check as popup fills (`docs/tech/browser-extension.md`).
 */
export function startCommands(deps: CommandDeps): void {
  const menus = (browser as unknown as { contextMenus?: MenusApi }).contextMenus;
  if (menus) {
    const setUp = () => void createMenus(menus).catch(() => {});
    browser.runtime.onInstalled.addListener(setUp);
    browser.runtime.onStartup.addListener(setUp);
    browser.contextMenus.onClicked.addListener((info, tab) => {
      const action = menuAction(info.menuItemId);
      if (!action) return;
      void gestureTab(tab).then((t) => {
        const target = t && menuTarget(t, info);
        if (!target) return;
        if (action.kind === "fill") return runFill(deps, target, action.role);
        // Embedded frames take fills only (`features/autofill/content-frame.ts`).
        if (target.frameId !== 0) return;
        const msg: GenerateFillMessage = { type: "generate-fill" };
        return deps.sendToTab(target.id, msg);
      });
    });
  }
  browser.commands?.onCommand.addListener((command, tab) => {
    if (command !== FILL_COMMAND) return;
    void gestureTab(tab).then(async (t) => t && runFill(deps, await shortcutTarget(deps, t)));
  });
}
