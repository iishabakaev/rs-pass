import { type Backend, BackendError } from "../backend";
import { estimateStrength } from "./generator";
import { toSummary } from "./items";
import type { MockState, StoredItem } from "./state";

type HealthCommands = Pick<
  Backend,
  "healthReport" | "healthBreachCheck" | "healthDismiss" | "healthRestore"
>;
type Finding = Parameters<Backend["healthDismiss"]>[1];

/** Mock-only samples; the real lists live in crates/health. */
const TOTP_SITES = ["github.com", "google.com", "example.com"];
const PASSKEY_SITES = new Set(["github.com", "accounts.google.com", "adobe.com"]);
function passkeyUpgrade(item: StoredItem, active: StoredItem[]) {
  const urls = item.fields.urls;
  const rules = item.fields.url_rules;
  if (!Array.isArray(urls)) return false;
  const username = item.fields.username;
  const sameUser = typeof username === "string" ? username.trim().toLowerCase() : "";
  const keys = active.flatMap((other) =>
    other.vault === item.vault
      ? (other.passkeys ?? []).filter(
          (key) =>
            other.id === item.id || (sameUser && key.user_name.trim().toLowerCase() === sameUser),
        )
      : [],
  );
  return urls.some((raw, i) => {
    if (Array.isArray(rules) && ["never", "regex"].includes(rules[i] ?? "")) return false;
    try {
      const url = new URL(raw.includes("://") ? raw : `https://${raw}`);
      const host = url.hostname.replace(/\.$/, "");
      return (
        url.protocol === "https:" &&
        !url.port &&
        !url.username &&
        !url.password &&
        PASSKEY_SITES.has(host.replace(/^www\./, "")) &&
        !keys.some((key) => host === key.rp_id || host.endsWith(`.${key.rp_id}`))
      );
    } catch {
      return false;
    }
  });
}

const BREACHED: Record<string, number> = { hunter2: 17_043, password: 9_545_824 };

function logins(state: MockState): [StoredItem, string][] {
  return [...state.items.values()].flatMap((item) => {
    const password = item.secrets.password;
    return item.kind === "login" && item.trashed_at === null && password ? [[item, password]] : [];
  });
}

const host = (url: string) => {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
};

/** `MM/YYYY` (or `MM/YY`) card expiry → months from now (negative: expired). */
function monthsLeft(expiry: unknown, now = new Date()): number | null {
  const m = typeof expiry === "string" ? expiry.match(/^(\d{2})\/(\d{4}|\d{2})$/) : null;
  if (!m) return null;
  const year = Number(m[2]) + (m[2]?.length === 2 ? 2000 : 0);
  const end = new Date(year, Number(m[1]), 1);
  return (end.getTime() - now.getTime()) / (30 * 86_400_000);
}

export function healthCommands(state: MockState): HealthCommands {
  const unlocked = () => {
    if (!state.unlocked) throw new BackendError("locked");
  };
  /** `<item id> <finding>`; the core stores them in the item. */
  const dismissed = new Set<string>();
  const open = (item: StoredItem, finding: Finding) => !dismissed.has(`${item.id} ${finding}`);
  const cards = () =>
    [...state.items.values()].filter((i) => i.kind === "card" && i.trashed_at === null);
  return {
    healthReport: async () => {
      unlocked();
      const all = logins(state);
      const groups = new Map<string, StoredItem[]>();
      for (const [item, pw] of all) groups.set(pw, [...(groups.get(pw) ?? []), item]);
      const urls = (item: StoredItem) => (Array.isArray(item.fields.urls) ? item.fields.urls : []);
      const active = [...state.items.values()].filter(
        (i) => i.kind === "login" && i.trashed_at === null,
      );
      const left = (i: StoredItem) => monthsLeft(i.fields.expiry);
      return {
        weak: all
          .map(([item, pw]) => ({ item: toSummary(item), score: estimateStrength(pw).score }))
          .filter((w) => w.score < 3),
        reused: [...groups.values()]
          .filter((g) => g.length > 1)
          .map((g) => g.map((i) => toSummary(i))),
        old: [],
        missing_2fa: all
          .filter(([item]) => !item.secrets.totp)
          .filter(([item]) => urls(item).some((u) => TOTP_SITES.some((s) => host(u).endsWith(s))))
          .map(([item]) => toSummary(item)),
        passkey_upgrades: all
          .filter(([i]) => open(i, "passkey_upgrade") && passkeyUpgrade(i, active))
          .map(([i]) => toSummary(i)),
        insecure_urls: active
          .filter((i) => urls(i).some((u) => u.startsWith("http://")))
          .filter((i) => open(i, "insecure_url"))
          .map((i) => toSummary(i)),
        expired_cards: cards()
          .filter((i) => (left(i) ?? 1) < 0 && open(i, "card_expired"))
          .map((i) => toSummary(i)),
        expiring_cards: cards()
          .filter((i) => {
            const m = left(i);
            return m !== null && m >= 0 && m <= 2 && open(i, "card_expiring");
          })
          .map((i) => toSummary(i)),
        dismissed: [...dismissed].flatMap((key) => {
          const [id, finding] = key.split(" ") as [string, Finding];
          const item = state.items.get(id);
          if (
            !item ||
            (finding === "passkey_upgrade" &&
              (!item.secrets.password || item.trashed_at || !passkeyUpgrade(item, active)))
          )
            return [];
          return [{ item: toSummary(item), finding }];
        }),
      };
    },
    healthDismiss: async (item, finding) => {
      unlocked();
      dismissed.add(`${item} ${finding}`);
      return null;
    },
    healthRestore: async (item, finding) => {
      unlocked();
      dismissed.delete(`${item} ${finding}`);
      return null;
    },
    healthBreachCheck: async () => {
      unlocked();
      if (!state.settings.breach_check_enabled) throw new BackendError("breach_check_disabled");
      return logins(state)
        .filter(([, pw]) => BREACHED[pw] !== undefined)
        .map(([item, pw]) => ({ item: toSummary(item), count: BREACHED[pw] ?? 0 }));
    },
  };
}
