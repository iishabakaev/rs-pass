import {
  type Backend,
  BackendError,
  type MemberKeyView,
  type MemberView,
  type VaultSummary,
  type VaultsJoined,
} from "../backend";
import type { MockState, MockVault } from "./state";
import { syncOf } from "./sync";
import { toVaultSummary } from "./vaults";

type SharingCommands = Pick<
  Backend,
  | "accountKey"
  | "memberKeyCheck"
  | "vaultMembers"
  | "vaultShare"
  | "vaultDirectorySupported"
  | "vaultDirectoryLookup"
  | "vaultSetRole"
  | "vaultRemoveMember"
  | "vaultLeave"
  | "vaultJoinSharedFolder"
  | "vaultJoinSharedIcloud"
  | "vaultJoinSharedServer"
  | "vaultRecreate"
>;

/** Joining from this server yields a vault whose owner (this account) is frozen (UI tests). */
const FROZEN_SERVER = "https://frozen.test";

const joinedOnly = (joined: VaultSummary[]): VaultsJoined => ({
  joined,
  present: 0,
  foreign: 0,
  failed: [],
});

const KEY = /^rsmk1-[a-z2-7]{20,}$/;
const OWN_KEY = `rsmk1-${"meowner".repeat(4)}`;

/** Stand-in for the Rust safety number: six groups of five digits from the key text. */
function safetyNumber(key: string): string {
  const groups: string[] = [];
  let h = 2166136261;
  for (let g = 0; g < 6; g++) {
    for (const c of key) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0;
    groups.push(String(h % 100_000).padStart(5, "0"));
  }
  return groups.join(" ");
}

const view = (key: string): MemberKeyView => ({ key, safety_number: safetyNumber(key) });

function parsed(text: string): string {
  const key = text.trim().toLowerCase();
  if (!KEY.test(key)) throw new BackendError("invalid_input");
  return key;
}

/** Browser stand-in. A vault joined from a folder makes this account a viewer, from a
 * server an editor (to show both modes). */
export function sharingCommands(state: MockState): SharingCommands {
  const vault = (id: string) => {
    if (!state.unlocked) throw new BackendError("locked");
    const found = state.vaults.find((v) => v.id === id);
    if (!found) throw new BackendError("not_found");
    return found;
  };
  const owned = (id: string) => {
    const v = vault(id);
    if (v.joinedAs && v.joinedAs !== "owner") throw new BackendError("not_owner");
    return v;
  };
  const member = (v: MockVault, userId: string) => {
    const found = v.members.find((m) => m.userId === userId && !m.removed);
    if (!found) throw new BackendError("not_member");
    return found;
  };
  const join = (id: string, joinedAs: MockVault["joinedAs"]) => {
    if (!state.unlocked) throw new BackendError("locked");
    if (state.vaults.some((v) => v.id === id)) throw new BackendError("already_initialized");
    const joined = { id, name: `Vault ${id.slice(0, 8)}`, members: [], joinedAs };
    state.vaults.push(joined);
    const now = new Date().toISOString();
    const itemId = crypto.randomUUID();
    // What the inviting owner already stored there.
    state.items.set(itemId, {
      id: itemId,
      vault: id,
      kind: "login",
      title: "Shared Wi-Fi",
      tags: [],
      favorite: false,
      notes: "",
      fields: { username: "guest", urls: [] },
      secrets: { password: "shared-wifi-pass" },
      custom: [],
      created: now,
      modified: now,
      trashed_at: null,
      history: [],
    });
    return toVaultSummary(state, joined);
  };
  const verify = (password: string) => {
    if (password !== state.password) throw new BackendError("wrong_password");
  };
  return {
    accountKey: async () => {
      if (!state.unlocked) throw new BackendError("locked");
      return view(OWN_KEY);
    },
    memberKeyCheck: async (key) => view(parsed(key)),
    vaultMembers: async (id) => {
      const v = vault(id);
      const me: MemberView = {
        user_id: "me",
        key: view(OWN_KEY),
        role: v.joinedAs ?? "owner",
        removed: false,
        me: true,
      };
      const others = v.members.map((m) => ({
        user_id: m.userId,
        key: view(m.key),
        role: m.role,
        removed: m.removed,
        me: false,
      }));
      return [me, ...others];
    },
    vaultDirectorySupported: async () => false,
    vaultDirectoryLookup: async () => ({ status: "unavailable" }),
    vaultShare: async (id, key, role, password) => {
      verify(password);
      const v = owned(id);
      const text = parsed(key);
      v.members = v.members.filter((m) => m.key !== text);
      v.members.push({ userId: crypto.randomUUID(), key: text, role, removed: false });
      return null;
    },
    vaultSetRole: async (id, userId, role, password) => {
      verify(password);
      member(owned(id), userId).role = role;
      return null;
    },
    vaultRemoveMember: async (id, userId, password) => {
      verify(password);
      member(owned(id), userId).removed = true;
      return null;
    },
    vaultLeave: async (id) => {
      const v = vault(id);
      if (!v.joinedAs) throw new BackendError(v.members.length ? "cannot_leave" : "not_member");
      // Like Rust: the local copy stays, read-only.
      v.joinedAs = "viewer";
      return null;
    },
    vaultJoinSharedFolder: async () => joinedOnly([join(crypto.randomUUID(), "viewer")]),
    vaultJoinSharedIcloud: async () => joinedOnly([join(crypto.randomUUID(), "viewer")]),
    vaultJoinSharedServer: async (server, vaultIds) => {
      if (!/^https:\/\//.test(server.trim())) throw new BackendError("invalid_server_url");
      const ids = [...new Set(vaultIds.map((id) => id.trim()).filter(Boolean))];
      if (!ids.length || ids.some((id) => !/^[0-9a-f-]{36}$/.test(id)))
        throw new BackendError("invalid_input");
      const result: VaultsJoined = { joined: [], present: 0, foreign: 0, failed: [] };
      for (const id of ids) {
        if (state.vaults.some((v) => v.id === id)) {
          result.present++;
          continue;
        }
        const joined = join(id, "editor");
        if (server.trim() === FROZEN_SERVER) {
          const v = vault(joined.id);
          v.joinedAs = "owner";
          v.frozen = true;
          v.members.push({
            userId: crypto.randomUUID(),
            key: `rsmk1-${"b".repeat(40)}`,
            role: "editor",
            removed: false,
          });
          result.joined.push(toVaultSummary(state, v));
        } else {
          result.joined.push(joined);
        }
      }
      return result;
    },
    vaultRecreate: async (id, password) => {
      verify(password);
      const old = vault(id);
      if (old.archived) throw new BackendError("read_only");
      const fresh: MockVault = {
        id: crypto.randomUUID(),
        name: old.name,
        members: old.members.filter((m) => !m.removed).map((m) => ({ ...m })),
      };
      state.vaults.push(fresh);
      let items = 0;
      for (const item of [...state.items.values()].filter((it) => it.vault === id)) {
        const copy = { ...item, id: crypto.randomUUID(), vault: fresh.id };
        state.items.set(copy.id, copy);
        items++;
      }
      old.archived = true;
      old.name = `${old.name} (archived)`;
      const { server } = syncOf(state, id);
      const url = server ? new URL(server) : null;
      return {
        vault: toVaultSummary(state, fresh),
        items,
        invited: fresh.members.map((m) => ({ key: view(m.key), role: m.role })),
        server: url && (url.pathname === "/" ? url.origin : `${url.origin}/…`),
      };
    },
  };
}
