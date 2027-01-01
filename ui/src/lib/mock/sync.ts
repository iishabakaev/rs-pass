import {
  type Backend,
  BackendError,
  type Platform,
  type SyncDevice,
  type SyncStatus,
  type SyncTransport,
  type SyncVaultError,
} from "../backend";
import { type MockState, PERSONAL_VAULT_ID, type VaultSync } from "./state";

type SyncCommands = Pick<
  Backend,
  | "syncDeleteFromServer"
  | "syncStatus"
  | "syncUsage"
  | "syncManagedServer"
  | "syncAttach"
  | "syncDetach"
  | "syncNow"
  | "syncNowAll"
  | "syncAnyAttached"
  | "syncDevices"
  | "syncRevoke"
  | "syncJoinPick"
  | "syncJoinIcloud"
  | "syncIcloudSupported"
  | "p2pDiscoverySupported"
  | "syncJoin"
  | "syncJoinServer"
  | "onSyncUpdated"
>;

const FOLDER = "/Users/me/Library/Mobile Documents/com~apple~CloudDocs/rs-pass";
const ICLOUD_FOLDER = "/private/var/mobile/Library/Mobile Documents/iCloud~dev~rs-pass/Documents";
/** Mirrors the desktop check: `https://`, plain `http://` for loopback only. */
function checkServerUrl(server: string) {
  let url: URL;
  try {
    url = new URL(server.trim());
  } catch {
    throw new BackendError("invalid_server_url");
  }
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  const ok = url.protocol === "https:" || (url.protocol === "http:" && loopback);
  if (!ok || url.username || url.password || url.search || url.hash)
    throw new BackendError("invalid_server_url");
  return server.trim();
}

/** Browser stand-in: per vault one simulated shared folder or server, and a second device. */
export function syncOf(state: MockState, vault: string): VaultSync {
  if (!state.unlocked) throw new BackendError("locked");
  if (!state.vaults.some((v) => v.id === vault)) throw new BackendError("not_found");
  let sync = state.sync.get(vault);
  if (!sync) {
    sync = { folder: null, server: null, p2p: null, lastSync: null };
    state.sync.set(vault, sync);
  }
  return sync;
}

function syncStatus(state: MockState, vault: string): SyncStatus {
  const { folder, server, p2p, lastSync } = syncOf(state, vault);
  const record = state.vaults.find((v) => v.id === vault);
  return {
    folder,
    server: server ? serverLabel(server) : null,
    p2p: p2p && {
      ...p2p,
      id: "5f".repeat(32),
      can_pair_device: Boolean(record && !record.joinedAs && !record.frozen && !record.archived),
    },
    vault_id: vault,
    last_sync: lastSync,
    last_error: null,
    device_errors: [],
    conflicts: [],
  };
}

function serverLabel(address: string) {
  const url = new URL(address);
  return url.pathname === "/" ? url.origin : `${url.origin}/…`;
}

/** This device and a second one. */
function devices({ lastSync, revoked = [] }: VaultSync): SyncDevice[] {
  const added = new Date(Date.now() - 86_400_000).toISOString();
  const device = (id: string, name: string, platform: string, current: boolean) => ({
    id,
    name,
    platform,
    added,
    last_seen: current ? lastSync : added,
    current,
    revoked: revoked.includes(id),
  });
  return [device("d1", "This Mac", "macos", true), device("d2", "Work laptop", "linux", false)];
}

/** Mirrors `crate::commands::sync::p2p::attach`. */
function checkRelay(relay: string | null) {
  if (relay && relay !== "n0" && !relay.startsWith("https://")) {
    throw new BackendError("invalid_server_url");
  }
}

/** One vault onto `transport`; refuses a vault that already syncs elsewhere. */
function attachOne(sync: VaultSync, transport: SyncTransport) {
  if (transport.kind === "folder" || transport.kind === "icloud") {
    const folder = transport.kind === "icloud" ? ICLOUD_FOLDER : FOLDER;
    if (sync.folder && sync.folder !== folder) throw new BackendError("already_attached");
    sync.folder = folder;
  } else if (transport.kind === "server") {
    const checked = checkServerUrl(transport.url);
    if (sync.server && sync.server !== checked) {
      throw new BackendError("already_attached");
    }
    sync.server = checked;
  } else {
    checkRelay(transport.relay);
    sync.p2p = { relay: transport.relay, mdns: transport.mdns };
  }
}

export function syncCommands(
  state: MockState,
  onJoin: (secretKey: string) => void,
  platform: Platform = "desktop",
): SyncCommands {
  let joinPicked = false;
  const of = (vault: string) => syncOf(state, vault);
  const status = (vault: string) => syncStatus(state, vault);
  const run = (sync: VaultSync) => {
    if (!sync.folder && !sync.server && !sync.p2p) throw new BackendError("not_attached");
    sync.lastSync = new Date().toISOString();
    return { pushed: 0, pulled: 0, merged: 0, purged: 0, conflicts: [], errors: [] };
  };
  const join = (password: string, secretKey: string, attach: Partial<VaultSync>) => {
    if (state.password !== null) throw new BackendError("already_initialized");
    if (!password) throw new BackendError("wrong_password");
    state.password = password;
    onJoin(secretKey.trim().toUpperCase());
    const sync = of(PERSONAL_VAULT_ID);
    Object.assign(sync, attach);
    run(sync);
    return null;
  };
  return {
    syncStatus: async (vault) => status(vault),
    syncManagedServer: async () => null,
    syncUsage: async (vault) => {
      const sync = of(vault);
      if (!sync.server) return null;
      return {
        stored_bytes: 1_000_000,
        quota_bytes: 10_000_000,
        device_count: devices(sync).length,
        device_limit: 10,
      };
    },
    syncAttach: async (vaults, transport) => {
      if (transport.kind === "folder" && platform !== "desktop") return null;
      if (transport.kind === "icloud" && platform !== "ios")
        throw new BackendError("icloud_unavailable");
      const attached: string[] = [];
      const failed: SyncVaultError[] = [];
      for (const vault of vaults) {
        try {
          const sync = of(vault);
          attachOne(sync, transport);
          run(sync);
          attached.push(vault);
        } catch (e) {
          if (attached.length === 0 || !(e instanceof BackendError)) throw e;
          const component = platform === "desktop" ? "DESK" : "MOB";
          const cause = e.code === "already_attached" ? "VAULT-ATTACHED" : "APP";
          failed.push({
            vault,
            error: { code: e.code, diagnostic: e.diagnostic ?? `${component}-SYNC-${cause}` },
          });
        }
      }
      return { attached, failed };
    },
    syncDeleteFromServer: async (vault, password) => {
      if (password !== state.password) throw new BackendError("wrong_password");
      const v = state.vaults.find((x) => x.id === vault);
      if (v?.joinedAs && v.joinedAs !== "owner") throw new BackendError("not_owner");
      if (!of(vault).server) throw new BackendError("not_attached");
      of(vault).server = null;
      of(vault).lastSync = null;
      return status(vault);
    },
    syncDetach: async (vault, method) => {
      const sync = of(vault);
      if (method === null) Object.assign(sync, { folder: null, server: null, p2p: null });
      else if (method === "folder" || method === "server" || method === "p2p") {
        if (!sync[method]) throw new BackendError("not_attached");
        sync[method] = null;
      } else throw new BackendError("invalid_input");
      sync.lastSync = null;
      return status(vault);
    },
    syncNow: async (vault) => run(of(vault)),
    syncNowAll: async () => {
      const attached = state.vaults
        .map((v) => of(v.id))
        .filter((s) => s.folder || s.server || s.p2p);
      const total = { pushed: 0, pulled: 0, merged: 0, purged: 0, conflicts: [], errors: [] };
      for (const sync of attached) run(sync);
      return { attached: attached.length, total, errors: [] };
    },
    syncAnyAttached: async () =>
      state.vaults.some(({ id }) => {
        const s = of(id);
        return Boolean(s.folder || s.server || s.p2p);
      }),
    syncDevices: async (vault) => devices(of(vault)),
    syncRevoke: async (vault, device, password) => {
      if (password !== state.password) throw new BackendError("wrong_password");
      const sync = of(vault);
      const v = state.vaults.find((x) => x.id === vault);
      // Mirrors the desktop: never in a shared vault (remove the member instead).
      if (v && (v.members.length > 0 || v.joinedAs !== undefined)) {
        throw new BackendError("invalid_input");
      }
      if (!devices(sync).some((d) => d.id === device && !d.current)) {
        throw new BackendError("invalid_input");
      }
      sync.revoked = [...(sync.revoked ?? []), device];
      return devices(sync);
    },
    syncJoinPick: async () => {
      joinPicked = true;
      return FOLDER;
    },
    syncJoinIcloud: async () => {
      joinPicked = true;
      return ICLOUD_FOLDER;
    },
    syncIcloudSupported: async () => platform === "ios",
    p2pDiscoverySupported: async () => platform !== "ios",
    syncJoin: async (password, secretKey) => {
      if (!joinPicked) throw new BackendError("not_found");
      join(password, secretKey, { folder: FOLDER });
      return { joined: [], present: 1, foreign: 0, failed: [] };
    },
    syncJoinServer: async (url, vaultId, password, secretKey) => {
      const server = checkServerUrl(url);
      if (vaultId.trim() !== PERSONAL_VAULT_ID) throw new BackendError("folder_no_vault");
      return join(password, secretKey, { server });
    },
    onSyncUpdated: async () => () => {},
  };
}
