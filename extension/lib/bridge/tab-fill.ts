import { IOS_SAFARI } from "../ios-safari";
import type { FillField, FillProbe, PopupFillResult, TabFillReply } from "./internal";
import { BridgeError, type NativeClient } from "./native-client";
import type { Credentials } from "./protocol";

export interface WebTab {
  id: number;
  url: string;
}

/** One frame of a tab (`frameId` 0 = top); `url` is the frame's own, from the browser. */
export interface FillTarget extends WebTab {
  frameId: number;
  ticket?: string;
  item?: string;
  topUrl?: string;
  page?: string;
}

export interface TabFillDeps {
  client: Pick<NativeClient, "request">;
  activeTab: () => Promise<{ id?: number; url?: string } | undefined>;
  probe: (target: FillTarget, message: FillProbe) => Promise<string | null>;
  /** Sends credentials to the content script of one frame (all fields, or only `role`). */
  deliverFill: (
    target: FillTarget,
    credentials: Credentials,
    role?: FillField,
    exactUrl?: true,
  ) => Promise<TabFillReply>;
  /** Frames of `tab` with a login form (`frame-locator.ts`). */
  locate: (tab: WebTab, selectedId?: number, all?: boolean) => Promise<FillTarget[]>;
  /** Item last filled per tab (`features/autofill/recent-items.ts`). */
  recent?: {
    remember(tabId: number, id: string): Promise<void>;
    get(tabId: number): Promise<string | null>;
  };
  /** Setting "copy one-time code after fill". */
  copyTotpEnabled?: () => Promise<boolean>;
}

const only = (c: Credentials, role: FillField): Credentials => ({
  username: role === "username" ? c.username : null,
  password: role === "password" ? c.password : null,
  totp: role === "totp" ? c.totp : null,
});

/** The current code on the desktop clipboard (concealed, auto-cleared); never in the extension. */
export async function copyTotp(deps: TabFillDeps, id: string): Promise<void> {
  if (!(await deps.copyTotpEnabled?.())) return;
  await deps.client.request("copy", { id, field: "totp" }).catch(() => {
    // the fill succeeded; a failed copy only means no code on the clipboard
  });
}

/** A random ID in the top document changes on reload, including same-URL reloads. */
export async function pageKey(deps: TabFillDeps, tab: WebTab): Promise<string | undefined> {
  const key = await deps.probe({ ...tab, frameId: 0 }, { type: "fill-page", url: tab.url });
  return key ? `${tab.id}.${key}` : undefined;
}

async function active(deps: TabFillDeps, target: FillTarget): Promise<boolean> {
  const tab = await deps.activeTab();
  if (tab?.id !== target.id || !tab.url || tab.url !== (target.topUrl ?? target.url)) return false;
  return !!target.page && target.page === (await pageKey(deps, { id: target.id, url: tab.url }));
}

export async function prepareTarget(
  deps: TabFillDeps,
  target: FillTarget,
  role?: FillField,
): Promise<FillTarget | null> {
  const top = { id: target.id, url: target.topUrl ?? target.url };
  const page = target.page ?? (await pageKey(deps, top));
  if (!page) return null;
  const ticket =
    target.ticket ??
    (await deps.probe(target, { type: "fill-prepare", url: target.url, role, id: target.item }));
  return ticket ? { ...target, page, ticket } : null;
}

export async function ready(
  deps: TabFillDeps,
  target: FillTarget,
  role?: FillField,
): Promise<boolean> {
  const { url, ticket, item: id } = target;
  return (
    !!ticket &&
    (await deps.probe(target, { type: "fill-ready", url, ticket, role, id })) === ticket &&
    active(deps, target)
  );
}

type LoginSelection = { vault?: string; revision?: string };

/** A single-use ticket ties the reply to its original document, URL, role and field nodes. */
export async function fillTab(
  deps: TabFillDeps,
  target: FillTarget,
  id: string,
  role?: FillField,
  selection?: LoginSelection,
  addSite = false,
): Promise<boolean> {
  if (!(await ready(deps, target, role))) return false;
  const params = { id, url: target.url, ...selection, ...(addSite && { add_site: true }) };
  const credentials = await deps.client.request("fill", params);
  if (!(await ready(deps, target, role))) return false;
  const fields = role ? only(credentials, role) : credentials;
  const args: [FillTarget, Credentials, FillField?, true?] = [{ ...target, item: id }, fields];
  if (IOS_SAFARI) args.push(role, true);
  else if (role) args.push(role);
  const reply = await deps.deliverFill(...args);
  if (!reply.filled) return false;
  await deps.recent?.remember(target.id, id);
  if (!role && reply.totpWanted && credentials.totp !== null && (await active(deps, target)))
    await copyTotp(deps, id);
  return true;
}

/** Never grant a new site by frame arrival order. Try matching forms without a write first. */
export async function fillLocated(
  deps: TabFillDeps,
  tab: WebTab,
  id: string,
  page: string,
  selection: LoginSelection,
  addSite = false,
  chosen?: string,
): Promise<PopupFillResult> {
  const none = { filled: false };
  if (page !== (await pageKey(deps, tab))) return none;
  const frames = await deps.locate(tab, undefined, addSite);
  const candidates: FillTarget[] = [];
  for (const frame of frames) {
    if (frame.id !== tab.id || (frame.frameId === 0 && frame.url !== tab.url)) continue;
    const target = await prepareTarget(deps, {
      ...frame,
      page,
      topUrl: tab.url,
      item: id,
      ticket: chosen,
    });
    if (!target) continue;
    if (chosen && !(await ready(deps, target))) continue;
    try {
      return { filled: await fillTab(deps, target, id, undefined, selection) };
    } catch (err) {
      if (!(err instanceof BridgeError && err.code === "url_mismatch")) throw err;
      candidates.push(target);
    }
  }
  const first = candidates[0];
  if (!first) return none;
  if (!addSite) throw new BridgeError("url_mismatch");
  if (!selection.vault || !selection.revision) throw new BridgeError("not_found");
  if (chosen || (first.frameId === 0 && candidates.length === 1)) {
    return { filled: await fillTab(deps, first, id, undefined, selection, true) };
  }
  const top = new URL(tab.url).origin;
  return {
    filled: false,
    choices: candidates.flatMap(({ url, ticket }) => {
      const site = new URL(url);
      return ticket ? [{ ticket, top, site: site.origin + site.pathname }] : [];
    }),
  };
}
