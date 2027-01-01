import { browser } from "wxt/browser";
import { defineBackground } from "wxt/utils/define-background";
import { AgentBrowserFill, safariFillPoll } from "@/features/agents/browser-fill";
import { handleFrameInline } from "@/features/autofill/frame-inline/background";
import { handleDiagnosticMessage } from "@/features/background/diagnostics";
import { handleInternal, type RouterDeps } from "@/features/background/router";
import { startCommands } from "@/features/commands/background-commands";
import { acceptFrameCeremony } from "@/features/passkey/frame/background";
import { handleSaveMessage } from "@/features/save-login/background-save";
import type { SavePromptReady } from "@/features/save-login/messages";
import { addNeverSave, isNeverSave } from "@/features/save-login/never-list";
import { PendingSaves } from "@/features/save-login/pending";
import { loadSettings } from "@/features/settings/settings";
import { FrameLocator } from "@/lib/bridge/frame-locator";
import { connectHost } from "@/lib/bridge/host-port";
import {
  type DesktopEventMessage,
  type FillField,
  isLoginFrameClaim,
  type TabFillMessage,
  type TabFillReply,
} from "@/lib/bridge/internal";
import { NativeClient } from "@/lib/bridge/native-client";
import { indexedDbPairToken } from "@/lib/bridge/pair-token";
import { setPaired } from "@/lib/bridge/pairing-state";
import type { Credentials } from "@/lib/bridge/protocol";
import { memoryArea, RecentItems, type SessionArea } from "@/lib/bridge/recent-items";
import { isBridgeCall } from "@/lib/bridge/sender-policy";
import { SuggestCache } from "@/lib/bridge/suggest-cache";
import { type FillTarget, pageKey } from "@/lib/bridge/tab-fill";
import { DiagnosticBuffer, DiagnosticRelay } from "@/lib/diagnostics";
import { activateLocale } from "@/lib/i18n";
import { IOS_SAFARI } from "@/lib/ios-safari";

/** Tabs whose content script talked to us; they receive lock/unlock events. */
const contentTabs = new Set<number>();

function broadcast(event: DesktopEventMessage["event"]): void {
  const msg: DesktopEventMessage = { type: "desktop-event", event };
  browser.runtime.sendMessage(msg).catch(() => {
    // no popup open
  });
  for (const tabId of contentTabs) {
    browser.tabs.sendMessage(tabId, msg, { frameId: 0 }).catch(() => contentTabs.delete(tabId));
  }
}

const sendToTab = (tabId: number, msg: unknown): Promise<unknown> =>
  browser.tabs.sendMessage(tabId, msg, { frameId: 0 }).catch(() => undefined);

async function deliverFill(
  target: FillTarget,
  credentials: Credentials,
  role?: FillField,
  exactUrl?: true,
): Promise<TabFillReply> {
  const msg: TabFillMessage = {
    type: "fill",
    url: target.url,
    credentials,
    ticket: target.ticket,
    id: target.item,
    ...(role && { role }),
    ...(exactUrl && { exactUrl }),
  };
  // No reply = no content script in the frame (page predates install, or not http/https).
  const delivery = browser.tabs.sendMessage(target.id, msg, { frameId: target.frameId });
  const reply = (await (exactUrl ? delivery : delivery.catch(() => undefined))) as
    | Partial<TabFillReply>
    | undefined;
  if (exactUrl && typeof reply?.filled !== "boolean") throw new Error("fill reply unavailable");
  return { filled: reply?.filled === true, totpWanted: reply?.totpWanted === true };
}

/** `storage.session`: memory only, kept across service worker restarts. */
const sessionArea = (): SessionArea =>
  (browser.storage.session as SessionArea | undefined) ?? memoryArea();

function notifySavePrompt(tabId: number): void {
  const msg: SavePromptReady = { type: "save-prompt-ready" };
  browser.tabs.sendMessage(tabId, msg, { frameId: 0 }).catch(() => {
    // page still loading: its content script asks on start
  });
}

export default defineBackground(() => {
  activateLocale();
  const unlocks = new EventTarget();
  const recent = new RecentItems(sessionArea());
  let saves: PendingSaves | undefined;
  let suggests: SuggestCache | undefined;
  let agentFill: AgentBrowserFill | undefined;
  const diagnostics = new DiagnosticBuffer(browser.runtime.getManifest().version);
  let relay: DiagnosticRelay | undefined;
  const native = new NativeClient({
    connect: connectHost,
    tokens: IOS_SAFARI ? undefined : indexedDbPairToken,
    onDiagnostic: (event) => {
      diagnostics.record(event);
      if (["host_missing", "desktop_not_running", "timeout"].includes(event.code))
        relay?.setAvailable(false);
      void relay?.flush();
    },
    onReady: (method) => {
      relay?.setAvailable(true);
      // A status reply can come from a restarted desktop with no cached snapshot.
      void relay?.flush(method === "status" || method === "pair");
    },
    onUnpaired: () => {
      relay?.setAvailable(false);
      suggests?.clear("not_paired");
      void setPaired(false);
      broadcast("not_paired");
    },
    onAgentFill: (request) => {
      void agentFill?.fill(request);
    },
    onEvent: (event) => {
      if (event === "unlocked") unlocks.dispatchEvent(new Event("unlocked"));
      suggests?.clear();
      broadcast(event);
      if (event === "unlocked") void saves?.unlocked();
      if (event === "locked") saves?.locked();
    },
  });
  const diagnosticRelay = new DiagnosticRelay(diagnostics, native);
  relay = diagnosticRelay;
  if (!IOS_SAFARI) suggests = new SuggestCache(native);
  const client = suggests ?? native;
  saves = new PendingSaves({
    client,
    isNever: isNeverSave,
    addNever: addNeverSave,
    notify: notifySavePrompt,
    openApp: async () => {
      await client.request("open_app", {});
    },
  });
  const pending = saves;
  // Every frame of the tab gets the search; no credentials go with it.
  const frames = new FrameLocator(
    (tabId, msg) => browser.tabs.sendMessage(tabId, msg),
    browser.runtime.id,
  );
  const deps: RouterDeps = {
    client,
    extensionId: browser.runtime.id,
    origin: browser.runtime.getURL("/"),
    activeTab: async () =>
      (
        await browser.tabs.query({
          active: true,
          ...(IOS_SAFARI ? { currentWindow: true } : { lastFocusedWindow: true }),
        })
      )[0],
    deliverFill,
    probe: async (target, msg) => {
      const result: unknown = await browser.tabs
        .sendMessage(target.id, msg, { frameId: target.frameId })
        .catch(() => null);
      return typeof result === "string" ? result : null;
    },
    locate: async (tab, selectedId, all) => {
      const targets = await frames.locate(tab, selectedId, all);
      return IOS_SAFARI ? targets.filter((target) => target.frameId === 0) : targets;
    },
    setPaired: IOS_SAFARI ? async () => {} : setPaired,
    recent,
    copyTotpEnabled: async () => !IOS_SAFARI && (await loadSettings()).copyTotpAfterFill,
    onContentCaller: (tabId) => contentTabs.add(tabId),
    onDiagnostic: (event) => {
      diagnostics.record(event);
      void diagnosticRelay.flush();
    },
  };
  if (!IOS_SAFARI) {
    const safari = import.meta.env.SAFARI;
    const agentDeps = { ...deps, client: native, safari };
    agentFill = new AgentBrowserFill(agentDeps);
    if (safari) {
      const poll = safariFillPoll(agentDeps, agentFill);
      const check = () =>
        void indexedDbPairToken
          .load()
          .then((token) => (token ? poll() : undefined))
          .catch(() => {});
      const alarm = "rs-pass-agent-fill";
      browser.alarms.onAlarm.addListener(({ name }) => {
        if (name === alarm) check();
      });
      void browser.alarms.get(alarm).then((current) => {
        if (!current) void browser.alarms.create(alarm, { periodInMinutes: 1 });
      });
      browser.tabs.onActivated.addListener(check);
      browser.tabs.onUpdated.addListener((_id, change, tab) => {
        if (tab.active && change.status === "complete") check();
      });
      check();
    }
    startCommands({ ...deps, sendToTab });
    browser.runtime.onConnect.addListener((port) =>
      acceptFrameCeremony(port, {
        extensionId: deps.extensionId,
        client: native,
        sendTop: sendToTab,
        unlocks,
      }),
    );
  }
  browser.tabs.onRemoved.addListener((tabId) => {
    contentTabs.delete(tabId);
    pending.forget(tabId);
    void recent.forget(tabId);
  });
  browser.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    const diagnostic = handleDiagnosticMessage(msg, sender, {
      extensionId: deps.extensionId,
      origin: deps.origin,
      buffer: diagnostics,
      relay: diagnosticRelay,
    });
    if (diagnostic) {
      sendResponse(diagnostic);
      return undefined;
    }
    if (isLoginFrameClaim(msg)) {
      frames.claim(msg, sender);
      return undefined;
    }
    const inline = handleFrameInline(msg, sender, {
      extensionId: deps.extensionId,
      client: native,
      currentPage: async (id) => {
        const tab = await deps.activeTab();
        return tab?.id === id && tab.url ? pageKey(deps, { id, url: tab.url }) : undefined;
      },
      send: (tabId, frameId, message) => browser.tabs.sendMessage(tabId, message, { frameId }),
    });
    if (inline) {
      void inline.then(sendResponse);
      return true;
    }
    const save = handleSaveMessage(msg, sender, deps, pending);
    if (save) {
      void save.then(sendResponse);
      return true;
    }
    if (!isBridgeCall(msg)) return undefined;
    void handleInternal(msg, sender, deps).then(sendResponse);
    return true;
  });
});
