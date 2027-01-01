import type { BrowserContext, Page } from "@playwright/test";
import { EXTENSION_ID } from "./harness";

/** Chrome flag that allows `Extensions.triggerAction` over the Playwright CDP pipe. */
export const TOOLBAR_ARGS = ["--enable-unsafe-extension-debugging"];

declare const chrome: {
  windows: {
    getLastFocused(): Promise<{ id: number }>;
    create(data: { url: string; type: "popup"; focused: boolean }): Promise<unknown>;
    update(id: number, data: { focused: boolean }): Promise<unknown>;
  };
};

/**
 * Clicks the extension's toolbar button on `page`'s tab, which grants `activeTab` for it.
 * The real action popup it opens is invisible to Playwright; see {@link openPopupWindow}.
 */
export async function clickToolbarButton(context: BrowserContext, page: Page): Promise<void> {
  const browser = context.browser();
  if (!browser) throw new Error("no browser for CDP");
  const cdp = await browser.newBrowserCDPSession();
  const { targetInfos } = await cdp.send("Target.getTargets", {
    filter: [{ type: "tab" }],
  } as never);
  const tab = targetInfos.find((t) => t.url === page.url());
  if (!tab) throw new Error(`no tab target for ${page.url()}`);
  await cdp.send(
    "Extensions.triggerAction" as never,
    {
      id: EXTENSION_ID,
      targetId: tab.targetId,
    } as never,
  );
  await cdp.detach();
}

/**
 * Popup page in its own unfocused window, the previous window refocused, so the popup's
 * "active tab of the last focused window" is the page the toolbar button was clicked on.
 */
export async function openPopupWindow(context: BrowserContext): Promise<Page> {
  const [worker] = context.serviceWorkers();
  if (!worker) throw new Error("no extension service worker");
  const opened = context.waitForEvent("page", (p) => p.url().endsWith("/popup.html"));
  await worker.evaluate(async () => {
    const main = await chrome.windows.getLastFocused();
    await chrome.windows.create({ url: "popup.html", type: "popup", focused: false });
    await chrome.windows.update(main.id, { focused: true });
  });
  const popup = await opened;
  // The popup may query the active tab before the refocus lands.
  await popup.reload();
  return popup;
}
