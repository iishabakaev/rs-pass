import { type Backend, BackendError, type VaultSummary } from "../backend";
import type { MockState, MockVault } from "./state";

type VaultListCommands = Pick<
  Backend,
  | "vaultList"
  | "vaultHumanActivity"
  | "vaultTravelActive"
  | "vaultTravelSet"
  | "vaultAdd"
  | "vaultRename"
  | "vaultDelete"
  | "vaultSetSuggestWhileLocked"
  | "vaultBackup"
  | "vaultRestore"
  | "vaultRestoreStatus"
>;

function restoreStatus(
  state: MockState,
  id: string,
): Awaited<ReturnType<Backend["vaultRestoreStatus"]>> {
  const sync = state.sync.get(id);
  if (!sync?.folder && !sync?.server && !sync?.p2p) return { phase: "local", has_errors: false };
  if (sync.lastSync) return { phase: "checked", has_errors: false };
  return { phase: sync.p2p ? "waiting_for_peer" : "pending", has_errors: false };
}

/** Like Rust: trimmed, 1..=64 characters, unique ignoring case. */
function checkedName(state: MockState, name: string, renaming?: string): string {
  const trimmed = name.trim();
  if (!trimmed || [...trimmed].length > 64) throw new BackendError("invalid_input");
  const taken = state.vaults.some(
    (v) => v.id !== renaming && v.name.toLowerCase() === trimmed.toLowerCase(),
  );
  if (taken) throw new BackendError("vault_name_taken");
  return trimmed;
}

export function toVaultSummary(state: MockState, v: MockVault): VaultSummary {
  return {
    id: v.id,
    name: v.name,
    personal: state.vaults[0]?.id === v.id,
    items: [...state.items.values()].filter((it) => it.vault === v.id && !it.trashed_at).length,
    role: v.frozen ? "viewer" : (v.joinedAs ?? "owner"),
    shared: v.members.length > 0 || v.joinedAs !== undefined,
    can_leave: v.joinedAs !== undefined && !v.frozen,
    archived: Boolean(v.archived),
    suggest_while_locked: v.suggestWhileLocked !== false,
    can_recreate: Boolean(v.frozen && !v.archived),
  };
}

export function vaultListCommands(state: MockState, lock: Backend["vaultLock"]): VaultListCommands {
  const unlocked = () => {
    if (!state.unlocked) throw new BackendError("locked");
  };
  const summary = (v: MockVault) => toVaultSummary(state, v);
  return {
    vaultList: async () => {
      unlocked();
      return state.vaults.map(summary);
    },
    vaultHumanActivity: async (id) => {
      unlocked();
      const vault = state.vaults.find((v) => v.id === id);
      if (!vault) throw new BackendError("not_found");
      if (summary(vault).role !== "owner") throw new BackendError("not_owner");
      return [];
    },
    vaultTravelActive: async () => {
      unlocked();
      return state.travel !== null;
    },
    vaultTravelSet: async (ids, password) => {
      unlocked();
      if (password !== state.password) throw new BackendError("wrong_password");
      if (ids.length) {
        if (state.travel) throw new BackendError("travel_active");
        const vaults = state.vaults.filter((vault) => ids.includes(vault.id));
        if (vaults.length !== new Set(ids).size) throw new BackendError("invalid_input");
        const items = [...state.items.values()].filter((item) => ids.includes(item.vault));
        state.vaults = state.vaults.filter((vault) => !ids.includes(vault.id));
        for (const item of items) state.items.delete(item.id);
        state.travel = { vaults, items };
      } else if (state.travel) {
        state.vaults.push(...state.travel.vaults);
        for (const item of state.travel.items) state.items.set(item.id, item);
        state.travel = null;
      }
      return lock();
    },
    vaultAdd: async (name) => {
      unlocked();
      const vault = { id: crypto.randomUUID(), name: checkedName(state, name), members: [] };
      state.vaults.push(vault);
      return summary(vault);
    },
    vaultBackup: async (id) => {
      unlocked();
      const vault = state.vaults.find((v) => v.id === id);
      if (!vault) throw new BackendError("not_found");
      return `${vault.name} ${new Date().toISOString().slice(0, 10)}.rspass`;
    },
    // Browser stand-in for the file picker: "restores" the personal vault in place.
    vaultRestore: async (password) => {
      unlocked();
      if (password !== state.password) throw new BackendError("wrong_password");
      const vault = state.vaults[0];
      if (!vault) throw new BackendError("not_found");
      const sync = state.sync.get(vault.id);
      if (sync) sync.lastSync = null;
      return {
        vault_id: vault.id,
        name: vault.name,
        kept: "/Users/me/Library/Application Support/rs-pass/vault.rspass.before-restore",
        status: restoreStatus(state, vault.id),
      };
    },
    vaultRestoreStatus: async (id) => {
      unlocked();
      if (!state.vaults.some((v) => v.id === id)) throw new BackendError("not_found");
      return restoreStatus(state, id);
    },
    vaultSetSuggestWhileLocked: async (id, enabled) => {
      unlocked();
      const vault = state.vaults.find((v) => v.id === id);
      if (!vault) throw new BackendError("not_found");
      vault.suggestWhileLocked = enabled;
      return null;
    },
    vaultDelete: async (id, password) => {
      unlocked();
      if (password !== state.password) throw new BackendError("wrong_password");
      const i = state.vaults.findIndex((v) => v.id === id);
      if (i < 0) throw new BackendError("not_found");
      if (i === 0) throw new BackendError("invalid_input");
      state.vaults.splice(i, 1);
      for (const [key, item] of state.items) if (item.vault === id) state.items.delete(key);
      return null;
    },
    vaultRename: async (id, name) => {
      unlocked();
      const vault = state.vaults.find((v) => v.id === id);
      if (!vault) throw new BackendError("not_found");
      vault.name = checkedName(state, name, id);
      return null;
    },
  };
}
