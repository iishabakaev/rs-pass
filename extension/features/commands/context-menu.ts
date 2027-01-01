import { t } from "@lingui/core/macro";
import type { FillField } from "@/lib/bridge/internal";

type MenuAction = { kind: "fill"; role?: FillField } | { kind: "generate" };

const PARENT = "rs-pass";
const ACTIONS: Record<string, MenuAction> = {
  "rs-pass-fill-login": { kind: "fill" },
  "rs-pass-fill-username": { kind: "fill", role: "username" },
  "rs-pass-fill-password": { kind: "fill", role: "password" },
  "rs-pass-fill-totp": { kind: "fill", role: "totp" },
  "rs-pass-generate": { kind: "generate" },
};

export const menuAction = (id: string | number): MenuAction | null => ACTIONS[id] ?? null;

/** `contextMenus` subset (Chrome, Firefox, Safari). */
export interface MenusApi {
  removeAll(): Promise<void>;
  create(props: {
    id: string;
    parentId?: string;
    title?: string;
    type?: "separator";
    contexts: ["editable"];
    documentUrlPatterns: string[];
  }): unknown;
}

/** Editable fields of web pages only; items are static, the choice of login happens on click. */
export async function createMenus(menus: MenusApi): Promise<void> {
  await menus.removeAll();
  const base = {
    contexts: ["editable"] as ["editable"],
    documentUrlPatterns: ["http://*/*", "https://*/*"],
  };
  const titles: Record<string, string> = {
    "rs-pass-fill-login": t`Fill login`,
    "rs-pass-fill-username": t`Fill username`,
    "rs-pass-fill-password": t`Fill password`,
    "rs-pass-fill-totp": t`Fill one-time code`,
    "rs-pass-generate": t`Generate strong password`,
  };
  menus.create({ ...base, id: PARENT, title: "rs-pass" });
  for (const [id, title] of Object.entries(titles)) {
    if (id === "rs-pass-generate") {
      menus.create({ ...base, id: "rs-pass-separator", parentId: PARENT, type: "separator" });
    }
    menus.create({ ...base, id, parentId: PARENT, title });
  }
}
