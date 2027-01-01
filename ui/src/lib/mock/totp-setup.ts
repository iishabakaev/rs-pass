import { type Backend, BackendError, itemKey } from "../backend";
import { getItem, itemRevision, snapshot } from "./items";
import type { MockState, StoredItem } from "./state";

type TotpSetupCommands = Pick<
  Backend,
  "totpSetupPending" | "totpSetupApply" | "totpSetupCancel" | "onTotpSetupReceived"
>;

declare global {
  /** Browser dev and e2e: as if iOS opened rs-pass with this `otpauth://` link. */
  var rsPassMockOpenOtpauth: ((uri: string) => void) | undefined;
}

type Pending = NonNullable<MockState["pendingSetup"]>;

function parse(uri: string): Pending {
  const url = new URL(uri);
  if (url.protocol !== "otpauth:" || !url.searchParams.get("secret")) {
    throw new BackendError("invalid_input");
  }
  const label = decodeURIComponent(url.pathname.replace(/^\/+[^/]*\//, ""));
  const [prefix, name] = label.includes(":") ? label.split(":", 2) : [null, label];
  return {
    uri,
    id: crypto.randomUUID(),
    received: Date.now(),
    issuer: url.searchParams.get("issuer") ?? prefix ?? null,
    account: name?.trim() || null,
    shown: false,
  };
}

const letters = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");

/** Simplified Rust ranking: issuer vs title or website label, account vs username. */
function rank(item: StoredItem, link: Pending): number | null {
  const issuer = letters(link.issuer ?? "");
  const urls = (item.fields.urls as string[] | undefined) ?? [];
  const byIssuer =
    issuer !== "" &&
    (letters(item.title) === issuer ||
      urls.some((u) => letters(new URL(u).hostname.split(".").at(-2) ?? "") === issuer));
  const username = String(item.fields.username ?? "").toLowerCase();
  const byAccount = link.account !== null && username === link.account.toLowerCase();
  if (byIssuer) return byAccount ? 0 : 1;
  return byAccount ? 2 : null;
}

export function totpSetupCommands(
  state: MockState,
  insert: (item: Omit<StoredItem, "id" | "vault" | "created" | "trashed_at" | "history">) => string,
): TotpSetupCommands {
  function remaining(link: Pending) {
    const ms = link.received + 600_000 - Date.now();
    if (ms > 0 && ms <= 600_000) return ms;
    state.pendingSetup = null;
    return 0;
  }
  function current() {
    const link = state.pendingSetup;
    if (!link || !remaining(link)) return null;
    if (!state.unlocked) throw new BackendError("locked");
    return link;
  }
  function decision(id: string) {
    const link = current();
    if (!link?.shown || link.id !== id) throw new BackendError("not_found");
    return link;
  }
  const writable = (item: StoredItem) =>
    state.vaults.some((v) => v.id === item.vault && !v.archived && v.joinedAs !== "viewer");
  const listeners = new Set<() => void>();
  globalThis.rsPassMockOpenOtpauth = (uri) => {
    state.pendingSetup = parse(uri);
    for (const listener of listeners) listener();
  };
  const logins = () =>
    [...state.items.values()].filter(
      (i) => i.kind === "login" && i.trashed_at === null && writable(i),
    );
  return {
    totpSetupPending: async (query) => {
      const link = current();
      if (!link) return null;
      const q = query?.trim().toLowerCase() ?? "";
      const found = q
        ? logins().filter((i) => i.title.toLowerCase().includes(q))
        : logins()
            .map((i) => [i, rank(i, link)] as const)
            .filter((pair): pair is readonly [StoredItem, number] => pair[1] !== null)
            .sort((a, b) => a[1] - b[1])
            .map(([i]) => i);
      const ms = remaining(link);
      if (!ms) return null;
      link.shown = true;
      return {
        request_id: link.id,
        remaining_ms: ms,
        issuer: link.issuer,
        account: link.account,
        logins: found.slice(0, 20).map((i) => ({
          target: { id: i.id, vault_id: i.vault, revision: itemRevision(i) },
          title: i.title,
          username: typeof i.fields.username === "string" ? i.fields.username : null,
          has_code: Boolean(i.secrets.totp),
        })),
      };
    },
    totpSetupApply: async (requestId, target, replace) => {
      const link = decision(requestId);
      let id: string;
      if (target === null) {
        if (replace) throw new BackendError("invalid_input");
        const saved = insert({
          kind: "totp",
          title: link.issuer ?? link.account ?? "",
          tags: [],
          favorite: false,
          notes: "",
          fields: { issuer: link.issuer ?? "", account: link.account ?? "" },
          secrets: { uri: link.uri },
          custom: [],
          modified: new Date().toISOString(),
        });
        id = itemKey(getItem(state, saved).vault, saved);
      } else {
        id = itemKey(target.vault_id, target.id);
        const item = getItem(state, id);
        if (!writable(item)) throw new BackendError("read_only");
        if (item.kind !== "login" || item.trashed_at) throw new BackendError("not_found");
        if (itemRevision(item) !== target.revision) throw new BackendError("item_changed");
        if (Boolean(item.secrets.totp) !== replace) throw new BackendError("invalid_input");
        snapshot(item);
        item.secrets = { ...item.secrets, totp: link.uri };
        item.modified = new Date().toISOString();
      }
      state.pendingSetup = null;
      return id;
    },
    totpSetupCancel: async (requestId) => {
      decision(requestId);
      state.pendingSetup = null;
      return null;
    },
    onTotpSetupReceived: async (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
}
