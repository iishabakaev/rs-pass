import { type Backend, BackendError, type FieldValue, type ItemKind } from "../backend";
import { DEFAULT_QUICK_SHORTCUT } from "../shortcuts";
import { getItem } from "./items";
import type { MockState, StoredItem } from "./state";

type QuickCommands = Pick<
  Backend,
  | "quickHide"
  | "quickIsPresented"
  | "quickOpenMain"
  | "quickShortcut"
  | "quickSetShortcut"
  | "onQuickShown"
  | "onQuickHidden"
  | "quickDetail"
>;

/** Index-tier field keys per kind, as `quick_detail` sends them. */
const INDEX_FIELDS: Partial<Record<ItemKind, string[]>> = {
  login: ["username", "urls"],
  card: ["brand"],
  ssh_key: ["public_key", "fingerprint", "hosts"],
  age_key: ["recipient"],
  openbao_credential: ["address", "namespace"],
  bank_account: [],
  software_license: [],
  crypto_wallet: [],
  wifi: [],
  id_document: [],
  api_credential: [],
};

function indexFields(item: StoredItem): Record<string, FieldValue> {
  const fields: Record<string, FieldValue> = {};
  for (const key of INDEX_FIELDS[item.kind] ?? []) {
    const value = item.fields[key];
    if (value && value.length > 0) fields[key] = value;
  }
  const last4 = item.kind === "card" && item.secrets.number?.replace(/\D/g, "").slice(-4);
  if (last4) fields.number = `•••• ${last4}`;
  return fields;
}

/** `localStorage` key (e2e): while set, setting a shortcut fails as taken by another app. */
const MOCK_SHORTCUT_TAKEN_KEY = "rs-pass:mock-shortcut-taken";
/** `localStorage` key (e2e): the last shortcut set, as sent (`""` = off). */
const MOCK_SHORTCUT_SENT_KEY = "rs-pass:mock-shortcut-sent";

const storage = () => {
  try {
    return globalThis.localStorage;
  } catch {
    return undefined;
  }
};

/** Browser stand-in: no second window or global shortcut; the setting is kept in memory. */
export function quickCommands(state: MockState): QuickCommands {
  let shortcut: string | null = DEFAULT_QUICK_SHORTCUT;
  return {
    quickIsPresented: async () => true,
    quickHide: async () => {},
    quickOpenMain: async () => {},
    quickShortcut: async () => shortcut,
    quickSetShortcut: async (next) => {
      if (next && typeof storage()?.getItem(MOCK_SHORTCUT_TAKEN_KEY) === "string") {
        throw new BackendError("shortcut_unavailable");
      }
      shortcut = next?.trim() || null;
      storage()?.setItem(MOCK_SHORTCUT_SENT_KEY, next ?? "");
      return null;
    },
    onQuickShown: async () => () => {},
    onQuickHidden: async () => () => {},
    quickDetail: async (id) => {
      if (!state.unlocked) throw new BackendError("locked");
      const item = getItem(state, id);
      const secrets = Object.keys(item.secrets).filter((k) => item.secrets[k]);
      return { id, kind: item.kind, title: item.title, fields: indexFields(item), secrets };
    },
  };
}
