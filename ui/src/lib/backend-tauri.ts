import { getCurrentWebview } from "@tauri-apps/api/webview";
import type { Backend, BackendErrorCode } from "./backend";
import { BackendError } from "./backend";
import { commands, events } from "./bindings";

function toBackendError(error: unknown): BackendError {
  const object = typeof error === "object" && error !== null ? error : {};
  const code = "code" in object ? object.code : "internal";
  const diagnostic =
    "diagnostic" in object && typeof object.diagnostic === "string" ? object.diagnostic : null;
  return new BackendError(code as BackendErrorCode, diagnostic);
}

type Command = (...args: never[]) => Promise<unknown>;

/** Generated commands with Rust `CommandError` rejections mapped to `BackendError`. */
const wrapped = Object.fromEntries(
  Object.entries(commands).map(([name, command]) => [
    name,
    (...args: never[]) =>
      (command as Command)(...args).catch((error: unknown) => {
        throw toBackendError(error);
      }),
  ]),
) as typeof commands;

export const tauriBackend: Backend = {
  ...wrapped,
  onLocked: (listener) => events.vaultLocked.listen(() => listener()),
  onReauthRequired: (listener) => events.vaultReauthRequired.listen(() => listener()),
  onSyncUpdated: (listener) =>
    events.syncUpdated.listen((e) =>
      listener(e.payload.error, e.payload.changed, e.payload.warning),
    ),
  onP2pPairing: (listener) => events.p2pPairing.listen((e) => listener(e.payload)),
  onSshAgentUnlock: (listener) => events.sshAgentUnlock.listen((e) => listener(e.payload)),
  onImportFileDropped: (listener) => events.importFileDropped.listen((e) => listener(e.payload)),
  onCredentialExchangeReceived: (listener) =>
    events.credentialExchangeReceived.listen(() => listener()),
  onGeneratorWidgetRequested: (listener) =>
    events.generatorWidgetRequested.listen(() => listener()),
  onTotpSetupReceived: (listener) => events.totpSetupReceived.listen(() => listener()),
  onFileDrag: (listener) =>
    getCurrentWebview().onDragDropEvent(({ payload }) => {
      if (payload.type === "enter") listener(payload.paths.length > 0);
      else if (payload.type !== "over") listener(false);
    }),
  onQuickShown: (listener) => events.quickShown.listen(() => listener()),
  onQuickHidden: (listener) => events.quickHidden.listen((e) => listener(e.payload.used)),
};
