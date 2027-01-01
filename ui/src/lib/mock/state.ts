import type {
  CustomField,
  FieldValue,
  ItemKind,
  MemberRole,
  PasskeySummary,
  Settings,
} from "../backend";

export interface StoredCustom extends Omit<CustomField, "value" | "id"> {
  value: string;
}

export interface ItemContent {
  attachments?: File[];
  kind: ItemKind;
  title: string;
  tags: string[];
  favorite: boolean;
  notes: string;
  fields: Record<string, FieldValue>;
  secrets: Record<string, string>;
  custom: StoredCustom[];
  modified: string;
  /** Logins: kept out of locked suggestions. */
  hideWhileLocked?: boolean;
  /** Logins: as Rust, created on websites or imported, never by the item form. */
  passkeys?: PasskeySummary[];
}

export interface StoredItem extends ItemContent {
  id: string;
  vault: string;
  created: string;
  trashed_at: string | null;
  history: (ItemContent & { version: number })[];
}

interface MockMember {
  userId: string;
  key: string;
  role: MemberRole;
  removed: boolean;
}

export interface MockVault {
  id: string;
  name: string;
  /** Other accounts; this account is the creator unless `joinedAs` is set. */
  members: MockMember[];
  /** Role of this account in a vault joined from someone else. */
  joinedAs?: MemberRole;
  /** Owner frozen out (two Secret Key changes at once), no other owner: can only recreate. */
  frozen?: boolean;
  /** Replaced by `vaultRecreate`: read-only. */
  archived?: boolean;
  /** This device keeps it out of locked suggestions when `false`. */
  suggestWhileLocked?: boolean;
}

/** Simulated sync attachment of one vault. */
export interface VaultSync {
  folder: string | null;
  server: string | null;
  p2p: { relay: string | null; mdns: boolean } | null;
  lastSync: string | null;
  /** Ids of devices revoked from this vault. */
  revoked?: string[];
}

export interface MockState {
  /** Per vault id. */
  sync: Map<string, VaultSync>;
  /** Personal vault first. */
  vaults: MockVault[];
  travel: { vaults: MockVault[]; items: StoredItem[] } | null;
  password: string | null;
  secretKey: string | null;
  unlocked: boolean;
  /** Vault just created: biometric unlock may be turned on without the password, once. */
  biometricOffer: boolean;
  items: Map<string, StoredItem>;
  pendingSetup: {
    uri: string;
    id: string;
    received: number;
    issuer: string | null;
    account: string | null;
    shown: boolean;
  } | null;
  /** Item id → last copy or reveal on this device (ISO). */
  lastUsed: Map<string, number>;
  settings: Settings;
}

/** Fixed so a second mock backend can "join" the first one's vault by id. */
export const PERSONAL_VAULT_ID = "0b3c1f6e-5a2d-4e8f-9c71-2d4a6b8e0f13";

export function createState(): MockState {
  return {
    vaults: [{ id: PERSONAL_VAULT_ID, name: "Personal", members: [] }],
    travel: null,
    sync: new Map(),
    password: null,
    secretKey: null,
    unlocked: false,
    biometricOffer: false,
    items: new Map(),
    pendingSetup: null,
    lastUsed: new Map(),
    settings: {
      auto_lock_minutes: 15,
      clipboard_clear_seconds: 30,
      background_lock_seconds: 120,
      default_url_rule: "domain",
      breach_check_enabled: false,
      favicons_enabled: false,
    },
  };
}

export const SECRET_CUSTOM_KINDS: ReadonlySet<string> = new Set(["hidden", "totp"]);
