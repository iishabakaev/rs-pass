import { type AuditEntry, type Backend, BackendError, type MemberRole } from "../backend";
import type { MockState } from "./state";
import { syncOf } from "./sync";

type ServiceCommands = Pick<
  Backend,
  | "serviceAccounts"
  | "serviceAccountCreate"
  | "serviceAccountRemove"
  | "serviceAccountAdd"
  | "vaultAudit"
  | "vaultAuditExport"
>;

interface MockServiceAccount {
  userId: string;
  name: string;
  role: MemberRole;
  removed: boolean;
}

const TOKEN = /^rsst1-[a-z2-7]{20,}$/;

/**
 * Browser stand-in: accounts per vault, tokens are random text; the access log shows one read
 * by this account and one by each service account.
 */
export function serviceCommands(state: MockState): ServiceCommands {
  const byVault = new Map<string, MockServiceAccount[]>();
  const onServer = (vault: string) => {
    if (!syncOf(state, vault).server) throw new BackendError("not_attached");
  };
  const verify = (password: string) => {
    if (password !== state.password) throw new BackendError("wrong_password");
  };
  const accounts = (vault: string) => {
    let list = byVault.get(vault);
    if (!list) {
      list = [];
      byVault.set(vault, list);
    }
    return list;
  };
  const token = () =>
    `rsst1-${Array.from(crypto.getRandomValues(new Uint8Array(40)), (b) => "abcdefghijklmnopqrstuvwxyz234567"[b % 32]).join("")}`;
  return {
    serviceAccounts: async (vault) => {
      onServer(vault);
      return accounts(vault).map((a) => ({
        user_id: a.userId,
        name: a.name,
        role: a.role,
        removed: a.removed,
      }));
    },
    serviceAccountCreate: async (vault, also, name, role, password) => {
      verify(password);
      if (!name.trim()) throw new BackendError("invalid_input");
      for (const v of [vault, ...also]) onServer(v);
      const userId = crypto.randomUUID().replaceAll("-", "");
      for (const v of [vault, ...also]) {
        accounts(v).push({ userId, name: name.trim(), role, removed: false });
      }
      return token();
    },
    serviceAccountRemove: async (vault, userId, password) => {
      verify(password);
      const found = accounts(vault).find((a) => a.userId === userId);
      if (!found) throw new BackendError("not_found");
      found.removed = true;
      return null;
    },
    serviceAccountAdd: async (vault, text, name, role, password) => {
      verify(password);
      onServer(vault);
      if (!TOKEN.test(text.trim())) throw new BackendError("invalid_input");
      const userId = crypto.randomUUID().replaceAll("-", "");
      accounts(vault).push({ userId, name: name.trim() || "ci", role, removed: false });
      return token();
    },
    vaultAudit: async (vault) => {
      onServer(vault);
      const title = [...state.items.values()].find((i) => i.vault === vault)?.title ?? null;
      const at = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();
      const read = (minutes: number, reader: AuditEntry["reader"], ip: string): AuditEntry => ({
        at: at(minutes),
        device: "1a2b3c4d",
        reader,
        ip,
        items: [{ id: "item", title }],
      });
      return [
        read(90, { kind: "you", name: null }, "192.0.2.10"),
        ...accounts(vault).map((a, i) =>
          read(30 - i, { kind: "service", name: a.name }, `198.51.100.${i + 1}`),
        ),
      ];
    },
    vaultAuditExport: async (vault) => {
      onServer(vault);
      return "rs-pass-access-log.csv";
    },
  };
}
