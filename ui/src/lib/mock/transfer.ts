import {
  type Backend,
  BackendError,
  type ImportFile,
  type ItemInput,
  type PasskeySummary,
} from "../backend";
import type { NewItem } from "./backend";
import { applyInput } from "./items";
import type { MockState } from "./state";

type TransferCommands = Pick<
  Backend,
  | "importPick"
  | "importPickKeyfile"
  | "importPreview"
  | "importRun"
  | "importRunNew"
  | "exportRun"
  | "onImportFileDropped"
  | "onCredentialExchangeReceived"
  | "credentialExchangeStatus"
  | "credentialExchangeReceive"
  | "credentialExchangeSend"
  | "onFileDrag"
>;

/** E2E stand-in for dragging a file onto the window (`window.rsPassMockDrag`). */
interface MockDrag {
  enter: () => void;
  drop: () => void;
}

const IMPORTED: ItemInput = {
  kind: "login",
  title: "Imported bank",
  tags: ["imported"],
  favorite: false,
  notes: "",
  fields: { username: "me@example.com", urls: ["https://bank.example.com"] },
  secrets: { password: "imported-Pass-1" },
  custom: [],
};

/** The file's login holds a passkey (as a Bitwarden or CXF export can). */
const IMPORTED_PASSKEY: PasskeySummary = {
  credential_id: "YmFuay1kZW1vLXBhc3NrZXk",
  rp_id: "bank.example.com",
  user_name: "me@example.com",
  user_display_name: null,
  created: "2026-05-02T08:00:00Z",
  discoverable: true,
};

const imported = () => ({ ...applyInput(IMPORTED), passkeys: [IMPORTED_PASSKEY] });

/** Browser stand-in: no file system, so picks and writes are simulated. */
export function transferCommands(
  state: MockState,
  insert: (item: NewItem, vault?: string) => string,
): TransferCommands {
  let picked = false;
  const unlocked = () => {
    if (!state.unlocked) throw new BackendError("locked");
  };
  const checkPicked = (format: string, filePassword: string | null) => {
    unlocked();
    if (!picked) throw new BackendError("not_found");
    if (format === "rs_pass_native" && !filePassword) throw new BackendError("password_required");
  };
  /** Same site and username already in the vault (the sample login, imported before). */
  const duplicate = () =>
    [...state.items.values()].find(
      (i) =>
        i.trashed_at === null &&
        i.title === IMPORTED.title &&
        i.fields.username === IMPORTED.fields.username,
    );
  const duplicateOf = () => duplicate()?.id ?? null;
  /** Skipping the duplicate adds the file's passkey to it, unless it holds it already. */
  const newPasskeys = () => {
    const held = duplicate()?.passkeys ?? [];
    const id = IMPORTED_PASSKEY.credential_id;
    return duplicate() && !held.some((p) => p.credential_id === id) ? 1 : 0;
  };
  const dragListeners = new Set<(over: boolean) => void>();
  const dropListeners = new Set<(file: ImportFile) => void>();
  const dropped: ImportFile = { file_name: "dropped_export.json", format: "bitwarden_json" };
  const drag: MockDrag = {
    enter: () => {
      for (const listener of dragListeners) listener(true);
    },
    drop: () => {
      for (const listener of dragListeners) listener(false);
      picked = true;
      for (const listener of dropListeners) listener(dropped);
    },
  };
  Object.assign(globalThis, { rsPassMockDrag: drag });
  const listen =
    <T>(set: Set<(value: T) => void>) =>
    async (listener: (value: T) => void) => {
      // Own entry per call: the same listener may be added again before an unlisten runs.
      const entry = (value: T) => listener(value);
      set.add(entry);
      return () => void set.delete(entry);
    };
  return {
    importPick: async () => {
      picked = true;
      return { file_name: "bitwarden_export.json", format: "bitwarden_json" };
    },
    importPickKeyfile: async () => "database.keyx",
    importPreview: async (format, filePassword) => {
      checkPicked(format, filePassword);
      const duplicate = duplicateOf();
      return {
        total: 1,
        by_kind: [{ kind: "login", count: 1 }],
        trashed: 0,
        duplicates: duplicate
          ? [{ title: IMPORTED.title, existing_id: duplicate, identical: false }]
          : [],
        passkeys_to_add: newPasskeys(),
        warnings: [],
      };
    },
    importRunNew: async (format, filePassword, vault) => {
      checkPicked(format, filePassword);
      picked = false;
      const existing = duplicate();
      if (existing) {
        const added = newPasskeys();
        if (added) existing.passkeys = [...(existing.passkeys ?? []), IMPORTED_PASSKEY];
        return { added: 0, trashed: 0, skipped: 1, passkeys_added: added, warnings: [] };
      }
      insert(imported(), vault ?? undefined);
      return { added: 1, trashed: 0, skipped: 0, passkeys_added: 0, warnings: [] };
    },
    onImportFileDropped: listen(dropListeners),
    onCredentialExchangeReceived: async () => () => {},
    credentialExchangeStatus: async () => null,
    credentialExchangeReceive: async () => null,
    credentialExchangeSend: async () => null,
    onFileDrag: listen(dragListeners),
    importRun: async (format, filePassword, vault) => {
      checkPicked(format, filePassword);
      insert(imported(), vault ?? undefined);
      picked = false;
      return {
        added: 1,
        trashed: 0,
        skipped: 0,
        passkeys_added: 0,
        warnings: [
          {
            item: "Imported bank",
            code: "passkey_unsupported",
            detail: null,
            message: "passkey skipped: expected a P-256 or Ed25519 key, RP ID and credential ID",
          },
        ],
      };
    },
    exportRun: async (format, masterPassword, filePassword, vault) => {
      unlocked();
      if (masterPassword !== state.password) throw new BackendError("wrong_password");
      if (format === "native" && !filePassword) throw new BackendError("password_required");
      const target = vault ?? state.vaults[0]?.id;
      const count = [...state.items.values()].filter(
        (i) => i.trashed_at === null && i.vault === target,
      ).length;
      const fileName = {
        native: "rs-pass-export.rspx",
        csv: "rs-pass-export.csv",
        cxf: "rs-pass-export.cxf.json",
      }[format];
      const warnings =
        format === "cxf"
          ? [
              {
                item: "example.com",
                code: "password_history_not_exported",
                detail: null,
                message: "password history not exported",
              },
            ]
          : [];
      return { file_name: fileName, count, warnings };
    },
  };
}
