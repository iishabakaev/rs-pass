import {
  BackendError,
  type CustomFieldInput,
  type FieldRef,
  type ItemDetail,
  type ItemFilter,
  type ItemInput,
  type ItemSummary,
  type ItemVersion,
  itemKey,
} from "../backend";
import { customHotpSource, hasHotp } from "./hotp";
import {
  type ItemContent,
  type MockState,
  SECRET_CUSTOM_KINDS,
  type StoredCustom,
  type StoredItem,
} from "./state";

const first = (value: unknown): string | null =>
  Array.isArray(value) ? (value[0] ?? null) : typeof value === "string" && value ? value : null;

function subtitle(item: StoredItem): string | null {
  const f = item.fields;
  switch (item.kind) {
    case "login":
      return first(f.username);
    case "card": {
      const last4 = item.secrets.number?.replace(/\D/g, "").slice(-4);
      return [first(f.brand), last4 && `•••• ${last4}`].filter(Boolean).join(" ") || null;
    }
    case "totp":
      return [first(f.issuer), first(f.account)].filter(Boolean).join(" · ") || null;
    case "ssh_key":
      return first(f.fingerprint);
    case "age_key":
      return first(f.recipient);
    case "openbao_credential":
      return first(f.address);
    default:
      return null;
  }
}

export function toSummary(item: StoredItem, lastUsed: number | null = null): ItemSummary {
  const urls = item.fields.urls;
  return {
    id: item.id,
    vault_id: item.vault,
    kind: item.kind,
    title: item.title,
    subtitle: subtitle(item),
    has_url: Array.isArray(urls) && urls.length > 0,
    // Absent when false, as Rust sends it.
    ...(item.passkeys?.length ? { has_passkey: true } : {}),
    tags: item.tags,
    favorite: item.favorite,
    trashed: item.trashed_at !== null,
    created: Date.parse(item.created),
    modified: Date.parse(item.modified),
    last_used: lastUsed,
  };
}

const changes = new WeakMap<StoredItem, number>();

export function touch(item: StoredItem) {
  changes.set(item, (changes.get(item) ?? 0) + 1);
}

export function itemRevision(item: StoredItem) {
  return `${itemKey(item.vault, item.id)}:${item.history.length}:${changes.get(item) ?? 0}`;
}

export function toDetail(item: StoredItem): ItemDetail {
  return {
    revision: itemRevision(item),
    id: item.id,
    vault_id: item.vault,
    kind: item.kind,
    title: item.title,
    tags: item.tags,
    favorite: item.favorite,
    hide_while_locked: item.kind === "login" && Boolean(item.hideWhileLocked),
    notes: item.notes,
    attachments: Object.fromEntries((item.attachments ?? []).map((f) => [f.name, f.size])),
    fields: item.fields,
    secrets: Object.keys(item.secrets).filter((k) => item.secrets[k]),
    hotp: hasHotp(item),
    custom: item.custom.map((c, i) => ({
      id: String(i),
      label: c.label,
      kind: c.kind,
      section: c.section,
      value: SECRET_CUSTOM_KINDS.has(c.kind) ? null : c.value,
      hotp: customHotpSource(item, c),
    })),
    passkeys: item.passkeys ?? [],
    created: item.created,
    modified: item.modified,
    trashed_at: item.trashed_at,
  };
}

export function matchesFilter(item: StoredItem, filter: ItemFilter): boolean {
  if (!filter.with_trash && (item.trashed_at !== null) !== Boolean(filter.trashed)) return false;
  if (filter.favorite && !item.favorite) return false;
  if (filter.kind && item.kind !== filter.kind) return false;
  if (filter.tag && !item.tags.includes(filter.tag)) return false;
  if (filter.vault && item.vault !== filter.vault) return false;
  return true;
}

export function findItem(state: MockState, id: string): StoredItem | undefined {
  let found: StoredItem | undefined;
  for (const item of state.items.values()) {
    if (item.id !== id && itemKey(item.vault, item.id) !== id) continue;
    if (found) return undefined;
    found = item;
  }
  return found;
}

export function getItem(state: MockState, id: string): StoredItem {
  const found = findItem(state, id);
  if (!found) throw new BackendError("not_found");
  return found;
}

export function removeItem(state: MockState, item: StoredItem) {
  for (const [key, value] of state.items) {
    if (value === item) state.items.delete(key);
  }
}

export function readSecret(item: StoredItem, field: FieldRef): string {
  if (field.startsWith("custom:")) {
    const custom = item.custom[Number(field.slice("custom:".length))];
    if (!custom) throw new BackendError("not_found");
    return custom.value;
  }
  const value = item.secrets[field];
  if (value === undefined) throw new BackendError("not_found");
  return value;
}

/** Like Rust: custom ids are positions in the stored item; unknown ids are new fields. */
function mergeCustom(prev: StoredItem | undefined, input: CustomFieldInput[]): StoredCustom[] {
  return input.map((c) => {
    const kept = c.id != null && /^\d+$/.test(c.id) ? prev?.custom[Number(c.id)]?.value : undefined;
    return { label: c.label, kind: c.kind, section: c.section, value: c.value ?? kept ?? "" };
  });
}

/** As the app: a login URL sent without a rule gets the default (here always base domain). */
function withUrlRules(fields: ItemInput["fields"]): ItemInput["fields"] {
  const urls = fields.urls;
  if (!Array.isArray(urls)) return fields;
  const rules = Array.isArray(fields.url_rules) ? fields.url_rules : [];
  return { ...fields, url_rules: urls.map((_, i) => rules[i] || "domain") };
}

export function applyInput(input: ItemInput, prev?: StoredItem): ItemContent {
  if (!input.title.trim()) throw new BackendError("invalid_input");
  const secrets = { ...prev?.secrets };
  for (const [key, value] of Object.entries(input.secrets)) {
    if (value) secrets[key] = value;
    else delete secrets[key];
  }
  return {
    kind: input.kind,
    title: input.title.trim(),
    tags: [...new Set(input.tags.map((t) => t.trim()).filter(Boolean))],
    favorite: input.favorite,
    hideWhileLocked: input.hide_while_locked ?? prev?.hideWhileLocked ?? false,
    notes: input.notes,
    fields: withUrlRules(input.fields),
    secrets,
    custom: mergeCustom(prev, input.custom),
    modified: new Date().toISOString(),
  };
}

export function snapshot(item: StoredItem): void {
  const { id: _id, vault: _v, created: _c, trashed_at: _t, history, ...content } = item;
  history.unshift({ ...structuredClone(content), version: history.length + 1 });
}

export function historyOf(item: StoredItem): ItemVersion[] {
  return item.history.map(({ version, modified, title }) => ({
    version: String(version),
    modified,
    title,
  }));
}
