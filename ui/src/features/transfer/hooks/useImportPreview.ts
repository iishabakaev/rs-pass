import { useState } from "react";
import { backend, type ImportFormat, type ImportPreviewResult } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";

/** Counts and duplicates of the chosen file against `vault`; nothing is written. Duplicates are
 * skipped by default when there are any. */
export function useImportPreview(vault?: string) {
  const [preview, setPreview] = useState<ImportPreviewResult | null>(null);
  const [skipDuplicates, setSkipDuplicates] = useState(true);
  const check = useSecretAction((f: ImportFormat, password: string | null) =>
    backend.importPreview(f, password, vault ?? null),
  );

  return {
    preview,
    skipDuplicates,
    pending: check.pending,
    error: check.error,
    setSkipDuplicates,
    reset: () => setPreview(null),
    async check(format: ImportFormat, password: string | null): Promise<void> {
      const done = await check.run(format, password);
      if (!done.ok) return;
      setPreview(done.value);
      setSkipDuplicates(done.value.duplicates.length > 0);
    },
  };
}
