import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { backend, type ImportFormat, type ImportResult } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";

/** Writes the chosen file into `vault`, all items or only the new ones (`skip`). */
export function useImportRun(vault?: string) {
  const client = useQueryClient();
  const [result, setResult] = useState<ImportResult | null>(null);
  const run = useSecretAction((f: ImportFormat, password: string | null, skip: boolean) =>
    skip
      ? backend.importRunNew(f, password, vault ?? null)
      : backend.importRun(f, password, vault ?? null),
  );

  return {
    result,
    pending: run.pending,
    error: run.error,
    clearResult: () => setResult(null),
    /** `onImported` runs after a successful write, before caches refresh. */
    async start(
      format: ImportFormat,
      password: string | null,
      skip: boolean,
      onImported: () => void,
    ): Promise<boolean> {
      const done = await run.run(format, password, skip);
      if (!done.ok) return false;
      setResult(done.value);
      onImported();
      await client.invalidateQueries();
      return true;
    },
  };
}
