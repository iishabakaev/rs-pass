import type { InternalResponse } from "@/lib/bridge/internal";
import { BridgeError } from "@/lib/bridge/native-client";
import type { ErrorCode, Method, Params, Suggestion } from "@/lib/bridge/protocol";
import { preferRecent } from "@/lib/bridge/recent-items";
import {
  type Authorized,
  authorize,
  type Caller,
  identifyCaller,
  isBridgeCall,
  isWebUrl,
  type SenderInfo,
} from "@/lib/bridge/sender-policy";
import {
  fillLocated,
  fillTab,
  pageKey,
  type TabFillDeps,
  type WebTab,
} from "@/lib/bridge/tab-fill";
import type { DiagnosticEvent } from "@/lib/diagnostics";

export type { WebTab };

export interface RouterDeps extends TabFillDeps {
  extensionId: string;
  /** Extension origin, e.g. `chrome-extension://<id>/`. */
  origin: string;
  /** Active tab of the last focused window. */
  activeTab: () => Promise<{ id?: number; url?: string } | undefined>;
  setPaired: (paired: boolean) => Promise<void>;
  /** Called for every content-script caller, so desktop events can reach its tab. */
  onContentCaller?: (tabId: number) => void;
  /** Failures before a native request; native failures are observed by NativeClient. */
  onDiagnostic?: (event: DiagnosticEvent) => void;
}

function localFailure(deps: RouterDeps, method: Method, code: ErrorCode): InternalResponse {
  if (method !== "diagnostics_push" && !(method === "suggest" && code === "no_tab"))
    deps.onDiagnostic?.({ event: "request_failed", method, code });
  return { ok: false, error: code };
}

async function resolveActiveTab(deps: RouterDeps): Promise<WebTab | null> {
  const tab = await deps.activeTab();
  return tab && typeof tab.id === "number" && isWebUrl(tab.url)
    ? { id: tab.id, url: tab.url }
    : null;
}

async function trackPairing(deps: RouterDeps, method: Method, result: unknown): Promise<void> {
  if (method === "status" || method === "pair") {
    await deps.setPaired((result as { paired?: unknown }).paired === true);
  }
}

async function forward(
  deps: RouterDeps,
  caller: Caller,
  call: Authorized,
  tab: WebTab | null,
): Promise<unknown> {
  const { method, params } = call;
  if (method === "fill") {
    const id = params.id as string;
    const selection =
      typeof params.vault === "string" && typeof params.revision === "string"
        ? { vault: params.vault, revision: params.revision }
        : {};
    if (caller.kind === "popup") {
      if (!tab || !call.page) return { filled: false };
      return fillLocated(
        deps,
        tab,
        id,
        call.page,
        selection,
        params.add_site === true,
        call.ticket,
      );
    }
    const top = { id: caller.tabId, url: caller.url };
    const target = {
      ...top,
      frameId: 0,
      item: id,
      ticket: call.ticket,
      page: await pageKey(deps, top),
    };
    return { filled: await fillTab(deps, target, id, call.role, selection) };
  }
  const popupList = caller.kind === "popup" && (method === "suggest" || method === "search");
  const page = popupList && tab ? await pageKey(deps, tab) : undefined;
  const result = await deps.client.request(method, params as Params<typeof method>);
  await trackPairing(deps, method, result);
  const tabId = caller.kind === "content" ? caller.tabId : tab?.id;
  if (method === "suggest" || method === "search") {
    const r = result as { items: Suggestion[] };
    const items =
      method === "suggest" && tabId !== undefined && deps.recent
        ? preferRecent(r.items, await deps.recent.get(tabId))
        : r.items;
    return { ...r, items: popupList ? items.map((item) => ({ ...item, page })) : items };
  }
  return result;
}

/** Handles one internal message; never throws. */
export async function handleInternal(
  msg: unknown,
  sender: SenderInfo,
  deps: RouterDeps,
): Promise<InternalResponse> {
  const caller = identifyCaller(sender, deps.extensionId, deps.origin);
  if (!caller || !isBridgeCall(msg)) return { ok: false, error: "forbidden" };
  const auth = authorize(msg, caller);
  if (!auth.ok) return localFailure(deps, msg.method, auth.error);
  const { params, url } = auth.call;
  if (caller.kind === "content") deps.onContentCaller?.(caller.tabId);
  let tab: WebTab | null = null;
  if (url === "sender" && caller.kind === "content") params.url = caller.url;
  try {
    if (url === "active-tab" || url === "active-tab-if-any") {
      tab = await resolveActiveTab(deps);
      if (!tab && url === "active-tab") return localFailure(deps, msg.method, "no_tab");
      if (tab) params.url = tab.url;
    }
    return { ok: true, result: await forward(deps, caller, auth.call, tab) };
  } catch (err) {
    const code = err instanceof BridgeError ? err.code : "internal";
    if (code === "not_paired") await deps.setPaired(false);
    if (!(err instanceof BridgeError)) return localFailure(deps, msg.method, code);
    return { ok: false, error: code };
  }
}
