import type {
  CommandError,
  CustomFieldKind,
  ErrorCode,
  ImportFile,
  ItemUse,
  Kind,
  P2pPairing,
  SshAgentUnlock,
  commands as tauriCommands,
} from "./bindings";

export type {
  AgentLogEntry,
  AgentSettings,
  AuditEntry,
  AutofillInfo,
  BatchOp,
  BiometricStatus,
  BrowserFamily,
  CredentialExchangeResult,
  CustomField,
  CustomFieldInput,
  CustomFieldKind,
  CustomHotpSource,
  DiagnosticReport,
  DismissedFinding,
  DuplicateGroup,
  DuplicatesResolved,
  EmergencyKit,
  ExportFormat,
  ExportResult,
  ExtensionSettings,
  FieldValue,
  Generated,
  HealthFinding,
  HealthReport,
  ImportFile,
  ImportFormat,
  ImportPreviewResult,
  ImportResult,
  ItemDetail,
  ItemFilter,
  ItemIcon,
  ItemInput,
  ItemSummary,
  ItemUse,
  ItemVersion,
  Kind as ItemKind,
  MemberKeyView,
  MemberRole,
  MemberView,
  NotRekeyed,
  OpenTarget,
  P2pOffer,
  P2pPairing,
  P2pStatus,
  PasskeySummary,
  PassphraseOptions,
  PasswordOptions,
  Platform,
  QuickDetail,
  ReaderKind,
  RejoinResult,
  SecretFileAction,
  SecretFileCommand,
  SecretFileEditor,
  SecretFileFormat,
  SecretFileOptions,
  ServiceAccountView,
  Settings,
  SnapshotAction,
  SnapshotIssue,
  SnapshotReceipt,
  SnapshotStatus,
  SshAgentKey,
  SshAgentStatus,
  SshAgentUnlock,
  Strength,
  SyncAllResult,
  SyncConflictView,
  SyncDevice,
  SyncDeviceError,
  SyncStatus,
  SyncTransport,
  SyncTransportError,
  SyncUsage,
  SyncVaultError,
  TotpCode,
  TotpSetup,
  TotpSetupLogin,
  TotpSetupTarget,
  VaultRecreated,
  VaultStatus,
  VaultSummary,
  VaultsJoined,
} from "./bindings";

/** Item routes, selections, and cache entries must distinguish copies in different vaults. */
export const itemKey = (vault: string, id: string) => `${vault}:${id}`;

export const ITEM_KINDS = [
  "login",
  "note",
  "card",
  "identity",
  "totp",
  "ssh_key",
  "age_key",
  "openbao_credential",
  "bank_account",
  "software_license",
  "crypto_wallet",
  "api_credential",
  "wifi",
  "id_document",
] as const satisfies readonly Kind[];

export const CUSTOM_FIELD_KINDS = [
  "text",
  "hidden",
  "url",
  "email",
  "phone",
  "date",
  "totp",
] as const satisfies readonly CustomFieldKind[];

/** Secret field key, `custom:<id>`, or `TOTP_CODE_FIELD`. */
export type FieldRef = string;
export const TOTP_CODE_FIELD = "totp_code";
/** Login username for `itemCopy`: not a secret, so outside the secret-access limits. */
export const USERNAME_FIELD = "username";
export const customFieldRef = (id: string): FieldRef => `custom:${id}`;

export type BackendErrorCode = ErrorCode;

export class BackendError extends Error {
  readonly code: BackendErrorCode;
  /** Error code shown under the message, e.g. `DESK-UNLOCK-VAULT-PASSWORD` (error-codes.md). */
  readonly diagnostic: string | null;

  constructor(code: BackendErrorCode, diagnostic: string | null = null) {
    super(code);
    this.name = "BackendError";
    this.code = code;
    this.diagnostic = diagnostic;
  }
}

/**
 * Command surface = tauri-specta `commands` (generated from Rust) plus the
 * `vault://locked`, `sync://updated`, `p2p://pairing` and other events. Rejections are `BackendError`.
 */
export type Backend = typeof tauriCommands & {
  onLocked(listener: () => void): Promise<() => void>;
  /** Background sync ran, or items changed outside the UI (`sync://updated`). */
  onSyncUpdated(
    listener: (error: CommandError | null, changed: boolean, warning: CommandError | null) => void,
  ): Promise<() => void>;
  /** Pairing progress of the open P2P offer on this device (`p2p://pairing`). */
  onP2pPairing(listener: (event: P2pPairing) => void): Promise<() => void>;
  /** The browser extension hit the secret-access limit (`vault://reauth-required`). */
  onReauthRequired(listener: () => void): Promise<() => void>;
  /** An SSH signature waits for unlock, or stopped waiting (`ssh-agent://unlock`). */
  onSshAgentUnlock(listener: (event: SshAgentUnlock) => void): Promise<() => void>;
  /** A file was dropped on the window; Rust holds it like a picked one (`import-file-dropped`). */
  onImportFileDropped(listener: (file: ImportFile) => void): Promise<() => void>;
  /** The OS offered credentials for import. */
  onCredentialExchangeReceived(listener: () => void): Promise<() => void>;
  onGeneratorWidgetRequested(listener: () => void): Promise<() => void>;
  /** An `otpauth://` link opened the app (iOS "Set Up Codes In"); Rust holds it (`totp://setup-received`). */
  onTotpSetupReceived(listener: () => void): Promise<() => void>;
  /** Files are dragged over the window (`true`) or no longer (`false`: dropped or left). */
  onFileDrag(listener: (over: boolean) => void): Promise<() => void>;
  /** The Quick Access window was shown (`quick://shown`). */
  onQuickShown(listener: () => void): Promise<() => void>;
  /** Quick Access hid while unlocked, with this device's last uses (`quick://hidden`). */
  onQuickHidden(listener: (used: ItemUse[]) => void): Promise<() => void>;
};

export const IS_TAURI = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

let loaded: Promise<Backend> | undefined;

function load(): Promise<Backend> {
  loaded ??= IS_TAURI
    ? import("./backend-tauri").then((m) => m.tauriBackend)
    : import("./mock/backend").then((m) =>
        m.createMockBackend({ seed: m.mockSeeded(), platform: m.mockPlatform() }),
      );
  return loaded;
}

export const backend = new Proxy({} as Backend, {
  get(_, name: keyof Backend) {
    return async (...args: unknown[]) => {
      const impl = await load();
      return (impl[name] as (...a: unknown[]) => Promise<unknown>)(...args);
    };
  },
});
