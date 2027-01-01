import { type Backend, BackendError } from "../backend";
import { mockPlatform } from "./autofill";
import type { MockState } from "./state";

type DiagnosticCommands = Pick<
  Backend,
  "settingsDiagnosticReport" | "settingsDiagnosticSave" | "settingsDiagnosticArchive"
>;

/** E2E save-dialog result: `cancel` or `error`; otherwise download the reviewed text. */
const MOCK_DIAGNOSTIC_SAVE_KEY = "rs-pass:mock-diagnostic-save";

export function diagnosticCommands(
  state: MockState,
  status: Pick<Backend, "biometricStatus" | "extensionSettings">,
): DiagnosticCommands {
  return {
    settingsDiagnosticReport: async () => {
      const [biometric, extension] = await Promise.all([
        status.biometricStatus(),
        status.extensionSettings(),
      ]);
      const counts = new Map<string, number>();
      if (state.unlocked) {
        for (const item of state.items.values()) {
          if (item.trashed_at === null) counts.set(item.kind, (counts.get(item.kind) ?? 0) + 1);
        }
      }
      const items = state.unlocked
        ? [...counts]
            .sort()
            .map(([kind, n]) => `${kind} ${n}`)
            .join(", ") || "none"
        : "not counted (locked)";
      return {
        version: "0.1.0",
        text: [
          "rs-pass diagnostic report",
          `app: rs-pass ${mockPlatform() === "desktop" ? "desktop" : "mobile"} 0.1.0 (browser mock)`,
          `biometric unlock: ${biometric.enabled ? "yes" : "no"}`,
          `extension paired: ${extension.paired.length > 0 ? "yes" : "no"}`,
          `vault files: ${state.vaults.length}`,
          `items: ${items}`,
          "logs: none\n",
        ].join("\n"),
      };
    },
    settingsDiagnosticSave: async (report) => {
      const outcome = globalThis.localStorage?.getItem(MOCK_DIAGNOSTIC_SAVE_KEY);
      if (outcome === "cancel") return false;
      const mobile = mockPlatform() !== "desktop";
      if (outcome === "error") {
        throw new BackendError(
          mobile ? "internal" : "file_exists",
          `${mobile ? "MOB" : "DESK"}-DEBUG-APP`,
        );
      }
      if (mobile) {
        (globalThis as { rsPassMockSharedReport?: string }).rsPassMockSharedReport = report;
        return false;
      }
      const url = URL.createObjectURL(new Blob([report], { type: "text/plain;charset=utf-8" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = "rs-pass-diagnostic-report.txt";
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 0);
      return true;
    },
    settingsDiagnosticArchive: async (report) => {
      const mobile = mockPlatform() !== "desktop";
      const outcome = globalThis.localStorage?.getItem(MOCK_DIAGNOSTIC_SAVE_KEY);
      if (outcome === "cancel") return false;
      if (outcome === "error") {
        throw new BackendError(
          mobile ? "internal" : "file_exists",
          `${mobile ? "MOB" : "DESK"}-DEBUG-APP`,
        );
      }
      // Browser mock records the native archive request; Rust owns ZIP creation.
      (globalThis as { rsPassMockArchivedReport?: string }).rsPassMockArchivedReport = report;
      return !mobile;
    },
  };
}
