import {
  type Backend,
  BackendError,
  itemKey,
  type Platform,
  TOTP_CODE_FIELD,
  USERNAME_FIELD,
} from "../backend";
import { accountCommands } from "./account";
import { agentCommands } from "./agents";
import { attachmentCommands } from "./attachments";
import { autofillCommands } from "./autofill";
import { biometricCommands } from "./biometric";
import { diagnosticCommands } from "./diagnostics";
import { duplicateCommands } from "./duplicates";
import { extensionCommands } from "./extension";
import {
  estimateStrength,
  generatePassphrase,
  generatePassword,
  generatorHistoryCommands,
} from "./generator";
import { healthCommands } from "./health";
import { hotpAvailability } from "./hotp";
import { hotpConsumer } from "./hotp-consumer";
import { itemToolCommands } from "./item-tools";
import {
  applyInput,
  findItem,
  getItem,
  historyOf,
  itemRevision,
  matchesFilter,
  readSecret,
  removeItem,
  snapshot,
  toDetail,
  toSummary,
  touch,
} from "./items";
import { p2pCommands } from "./p2p";
import { mockQrImage } from "./qr";
import { quickCommands } from "./quick";
import { pick } from "./random";
import { searchItems } from "./search";
import { seedContents } from "./seed";
import { serviceCommands } from "./service";
import { sharingCommands } from "./sharing";
import { sshAgentCommands } from "./ssh-agent";
import { createState, type MockState, type StoredItem } from "./state";
import { syncCommands } from "./sync";
import { computeTotp, parseTotp } from "./totp";
import { totpSetupCommands } from "./totp-setup";
import { transferCommands } from "./transfer";
import { vaultListCommands } from "./vaults";

/** 1×1 transparent GIF. */
const MOCK_ICON = "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7";

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** Same shape as the Rust Secret Key text form. */
function newSecretKey(): string {
  const group = (n: number) => Array.from({ length: n }, () => pick([...BASE32])).join("");
  return ["RP1", group(5), group(5), group(5), group(5), group(6)].join("-");
}

function totpSource(item: StoredItem): string {
  const source = item.kind === "totp" ? item.secrets.uri : item.secrets.totp;
  if (!source) throw new BackendError("not_found");
  return source;
}

function usernameOf(item: StoredItem): string {
  const name = item.kind === "login" ? item.fields.username : undefined;
  if (typeof name !== "string" || !name) throw new BackendError("not_found");
  return name;
}

export type NewItem = Omit<StoredItem, "id" | "vault" | "created" | "trashed_at" | "history">;

/** Like Rust: viewers (and removed members) read but do not write. */
function writable(state: MockState, vault: string) {
  const found = state.vaults.find((v) => v.id === vault);
  if (!found) throw new BackendError("not_found");
  if (found.archived || found.joinedAs === "viewer") throw new BackendError("read_only");
}

/** Into vault `vault`, the personal one by default. */
function insert(state: MockState, item: NewItem, vault = state.vaults[0]?.id ?? "") {
  writable(state, vault);
  const id = crypto.randomUUID();
  const created = item.modified;
  state.items.set(state.items.has(id) ? itemKey(vault, id) : id, {
    ...item,
    id,
    vault,
    created,
    trashed_at: null,
    history: [],
  });
  return id;
}

async function copyToClipboard(state: MockState, value: string) {
  await navigator.clipboard?.writeText(value);
  const seconds = state.settings.clipboard_clear_seconds;
  if (seconds > 0) setTimeout(() => void navigator.clipboard?.writeText(""), seconds * 1000);
  return null;
}

type VaultCommands = Pick<
  Backend,
  | "vaultStatus"
  | "vaultCreate"
  | "vaultUnlock"
  | "vaultReauth"
  | "vaultLock"
  | "vaultReset"
  | "vaultActivity"
  | "onLocked"
  | "onReauthRequired"
>;

function vaultCommands(state: MockState, seed: boolean): VaultCommands {
  const listeners = new Set<() => void>();
  return {
    vaultStatus: async () =>
      state.password === null ? "uninitialized" : state.unlocked ? "unlocked" : "locked",
    vaultCreate: async (password) => {
      if (state.password !== null) throw new BackendError("already_initialized");
      if (password.length < 8) throw new BackendError("invalid_input");
      state.password = password;
      state.secretKey = newSecretKey();
      state.unlocked = true;
      state.biometricOffer = true;
      if (seed) for (const item of seedContents()) insert(state, item);
      const created = new Date().toISOString();
      return {
        emergency_kit: { account_id: crypto.randomUUID(), secret_key: state.secretKey, created },
      };
    },
    vaultUnlock: async (password, secretKey) => {
      if (state.password === null) throw new BackendError("not_found");
      const typed = secretKey?.trim().toUpperCase();
      if ((typed && typed !== state.secretKey) || password !== state.password) {
        throw new BackendError("wrong_password");
      }
      state.unlocked = true;
      return null;
    },
    vaultReauth: async (password) => {
      if (!state.unlocked) throw new BackendError("locked");
      if (password !== state.password) throw new BackendError("wrong_password");
      return null;
    },
    vaultLock: async () => {
      const was = state.unlocked;
      state.unlocked = false;
      if (state.pendingSetup?.shown) state.pendingSetup = null;
      if (was) for (const listener of listeners) listener();
      return null;
    },
    vaultReset: async () => {
      if (state.unlocked) throw new BackendError("invalid_input");
      Object.assign(state, createState());
      return "/Users/me/Library/Application Support/rs-pass/reset-1";
    },
    /** The mock runs the UI idle timer instead. */
    vaultActivity: async () => {},
    onReauthRequired: async () => () => {},
    onLocked: async (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
}

type ItemCommands = Pick<Backend, `item${string}` & keyof Backend> &
  Pick<
    Backend,
    | "totpCode"
    | "totpScanQrImage"
    | "totpScanQrCamera"
    | "totpCancelQrCamera"
    | "totpConsumeHotp"
    | "totpConsumeCustomHotp"
    | "totpHotpAuthority"
    | "totpTransferHotp"
  >;

function itemCommands(state: MockState): ItemCommands {
  const unlocked = () => {
    if (!state.unlocked) throw new BackendError("locked");
    return state;
  };
  const item = (id: string) => getItem(unlocked(), id);
  /** An item this account may change. */
  const own = (id: string) => {
    const found = item(id);
    writable(state, found.vault);
    return found;
  };
  const done = <T>(_: T) => null;
  const consumeHotp = hotpConsumer(
    state,
    (vault) => writable(state, vault),
    (value) => copyToClipboard(state, value),
  );

  return {
    itemList: async (filter) =>
      [...unlocked().items.values()]
        .filter((i) => matchesFilter(i, filter))
        .sort((a, b) => a.title.localeCompare(b.title))
        .map((i) => toSummary(i, state.lastUsed.get(itemKey(i.vault, i.id)) ?? null)),
    itemSearch: async (query, filter, limit) =>
      searchItems(unlocked().items.values(), query, filter, limit),
    ...attachmentCommands(item, own),
    itemGet: async (id) => toDetail(item(id)),
    itemWifiQr: async (id) => {
      const network = item(id);
      if (
        network.kind !== "wifi" ||
        network.trashed_at ||
        !network.fields.ssid ||
        !network.fields.security
      )
        throw new BackendError("invalid_input");
      return mockQrImage;
    },
    itemReveal: async (id, field) => {
      const target = item(id);
      const value = readSecret(target, field);
      state.lastUsed.set(itemKey(target.vault, target.id), Date.now());
      return value;
    },
    itemCopy: async (id, field) => {
      const target = item(id);
      const value =
        field === TOTP_CODE_FIELD
          ? (await computeTotp(parseTotp(totpSource(target)))).code
          : field === USERNAME_FIELD
            ? usernameOf(target)
            : readSecret(target, field);
      state.lastUsed.set(itemKey(target.vault, target.id), Date.now());
      return copyToClipboard(state, value);
    },
    itemCreate: async (input, vault) => insert(unlocked(), applyInput(input), vault ?? undefined),
    // Like Rust `move_item`: same id, history comes along, gone from the source.
    itemMove: async (id, target) => {
      const source = own(id);
      if (source.vault === target) return source.id;
      writable(state, target);
      if ([...state.items.values()].some((i) => i.id === source.id && i.vault === target))
        throw new BackendError("already_initialized");
      source.vault = target;
      return source.id;
    },
    itemUpdate: async (id, input, revision) => {
      const prev = own(id);
      if (revision !== itemRevision(prev)) throw new BackendError("item_changed");
      if (prev.trashed_at) throw new BackendError("not_found");
      const next = applyInput(input, prev);
      snapshot(prev);
      return done(Object.assign(prev, next));
    },
    itemTrash: async (id) => {
      const target = own(id);
      target.trashed_at = new Date().toISOString();
      touch(target);
      return null;
    },
    itemRestore: async (id) => {
      const target = own(id);
      target.trashed_at = null;
      touch(target);
      return null;
    },
    itemPurge: async (id) => {
      if (own(id).trashed_at === null) throw new BackendError("invalid_input");
      return done(removeItem(state, own(id)));
    },
    itemHistory: async (id) => historyOf(item(id)),
    itemHistoryRestore: async (id, version) => {
      const target = own(id);
      const entry = target.history.find((h) => String(h.version) === version);
      if (!entry) throw new BackendError("not_found");
      const { version: _v, ...content } = structuredClone(entry);
      snapshot(target);
      return done(Object.assign(target, content, { modified: new Date().toISOString() }));
    },
    totpCode: async (id) => computeTotp(parseTotp(totpSource(item(id)))),
    totpConsumeHotp: (id) => consumeHotp(id),
    totpConsumeCustomHotp: (id, source) => consumeHotp(id, source),
    totpHotpAuthority: async (id) => {
      const selected = item(id);
      const vault = state.vaults.find((v) => v.id === selected.vault);
      const current = Boolean(
        vault && !vault.archived && vault.joinedAs !== "viewer" && !selected.trashed_at,
      );
      return {
        current,
        ...hotpAvailability(selected, current),
        device: { id: "local", name: null },
        targets: [],
      };
    },
    totpTransferHotp: async () => {
      throw new BackendError("invalid_input");
    },
    // Browser stand-in for the PNG picker: a typical 2FA setup QR code.
    totpScanQrImage: async () => {
      unlocked();
      return "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";
    },
    totpScanQrCamera: async () => ({ status: "unavailable" }),
    totpCancelQrCamera: async () => null,
    // Stand-in icon for `https` logins once website icons are on; no network in the mock.
    ...itemToolCommands(state, (vault) => writable(state, vault)),
    ...duplicateCommands(state, (vault) => writable(state, vault)),
    itemIcons: async (ids) =>
      ids.map((id) => {
        const target = state.settings.favicons_enabled ? findItem(unlocked(), id) : undefined;
        const urls = target?.fields.urls;
        const https = Array.isArray(urls) && urls.some((u) => u.startsWith("https://"));
        const on = target?.kind === "login" && https;
        return { id, url: on ? MOCK_ICON : null, pending: false };
      }),
  };
}

export { mockPlatform } from "./autofill";
export { mockSeeded } from "./seed";

/** In-memory stand-in for the Rust core, used outside Tauri (browser dev, tests). */
export function createMockBackend({
  seed = false,
  platform = "desktop",
}: {
  seed?: boolean;
  platform?: Platform;
} = {}): Backend {
  const state = createState();
  const session = vaultCommands(state, seed);
  const biometric = biometricCommands(state, platform);
  const extension = extensionCommands();
  const p2p = p2pCommands(state, (secretKey) => {
    state.secretKey = secretKey;
    state.unlocked = true;
    if (seed) for (const item of seedContents()) insert(state, item);
  });
  return countCalls({
    ...session,
    ...itemCommands(state),
    ...vaultListCommands(state, session.vaultLock),
    ...sharingCommands(state),
    snapshotList: async () => [],
    snapshotIssue: async () => {
      throw new BackendError("share_server_required");
    },
    snapshotRevoke: async () => {
      throw new BackendError("share_unavailable");
    },
    snapshotReceive: async () => {
      throw new BackendError("share_unavailable");
    },
    ...serviceCommands(state),
    ...accountCommands(state, newSecretKey),
    ...transferCommands(state, (item, vault) => insert(state, item, vault)),
    ...healthCommands(state),
    ...extension,
    ...sshAgentCommands(state),
    ...agentCommands(),
    ...quickCommands(state),
    ...totpSetupCommands(state, (item) => insert(state, item)),
    ...biometric,
    hardwareKeyStatus: async () => ({ slot: null, stale: false }),
    hardwareKeyEnroll: async () => {
      throw new BackendError("hardware_key_manager_missing");
    },
    hardwareKeyRemove: async () => {
      throw new BackendError("hardware_key_unavailable");
    },
    hardwareKeyUnlock: async () => {
      throw new BackendError("hardware_key_unavailable");
    },
    ...diagnosticCommands(state, { ...biometric, ...extension }),
    ...autofillCommands(platform),
    ...syncCommands(
      state,
      (secretKey) => {
        state.secretKey = secretKey;
        state.unlocked = true;
        if (seed) for (const item of seedContents()) insert(state, item);
      },
      platform,
    ),
    ...p2p,
    generatorWidgetTake: async () => false,
    onGeneratorWidgetRequested: async () => () => {},
    generatorPassword: async (options) => generatePassword(options),
    generatorPassphrase: async (options) => generatePassphrase(options),
    generatorStrength: async (password) => estimateStrength(password),
    generatorSetDefaults: async () => null,
    ...generatorHistoryCommands(state, (value) => copyToClipboard(state, value)),
    settingsGet: async () => ({ ...state.settings }),
    settingsSet: async (settings) => {
      state.settings = { ...settings };
      return null;
    },
    // Native file dialogs and file crypto stay in Rust; browser previews cancel the action.
    secretsTransform: async () => {
      if (!state.unlocked) throw new BackendError("locked");
      return false;
    },
    appSetLocale: async () => {},
    clipboardCopy: (value) => copyToClipboard(state, value),
  });
}

/** Calls per command so far, as `globalThis.rsPassMockCalls` (e2e: IPC counts). */
function countCalls(backend: Backend): Backend {
  const calls: Record<string, number> = {};
  (globalThis as { rsPassMockCalls?: Record<string, number> }).rsPassMockCalls = calls;
  const counted = Object.entries(backend).map(([name, command]) => [
    name,
    (...args: unknown[]) => {
      calls[name] = (calls[name] ?? 0) + 1;
      return (command as (...a: unknown[]) => unknown)(...args);
    },
  ]);
  return Object.fromEntries(counted) as Backend;
}
