import { useState } from "react";
import { backend, type ExportFormat, type ExportResult } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";

/** `master`: master password re-entry, checked in Rust before the save dialog opens. `vault`:
 * which vault to export (personal when absent). */
export function useExport(master: string, vault?: string) {
  const [result, setResult] = useState<ExportResult | null>(null);
  const action = useSecretAction((format: ExportFormat, password: string | null) =>
    backend.exportRun(format, master, password, vault ?? null),
  );
  return {
    result,
    pending: action.pending,
    error: action.error,
    /** Opens the save dialog in Rust; `false` if cancelled or failed. */
    async run(format: ExportFormat, password: string | null): Promise<boolean> {
      setResult(null);
      const done = await action.run(format, password);
      if (!done.ok || !done.value) return false;
      setResult(done.value);
      return true;
    },
  };
}
