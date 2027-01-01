import type { ImportFormat } from "@/lib/backend";
import { useImportFile } from "./useImportFile";
import { useImportPreview } from "./useImportPreview";
import { useImportRun } from "./useImportRun";

/** Import flow: pick or drop a file → format → preview (counts, duplicates) → run into `vault`
 * (personal when absent), optionally without the duplicates. File password stays in the
 * caller's input. */
export function useImport(vault?: string) {
  const checked = useImportPreview(vault);
  const importer = useImportRun(vault);
  const source = useImportFile(() => {
    checked.reset();
    importer.clearResult();
  });
  const { format } = source;

  return {
    file: source.file,
    received: source.received,
    format,
    keyfile: source.keyfile,
    preview: checked.preview,
    skipDuplicates: checked.skipDuplicates,
    result: importer.result,
    pending: source.pending || checked.pending || importer.pending,
    error: source.error ?? checked.error ?? importer.error,
    setSkipDuplicates: checked.setSkipDuplicates,
    resetPreview: checked.reset,
    setFormat(next: ImportFormat | null) {
      source.setFormat(next);
      checked.reset();
    },
    pickFile: source.pickFile,
    receiveCredentials: source.receiveCredentials,
    pickKeyfile: source.pickKeyfile,
    /** Counts and duplicates; nothing is written. */
    async check(password: string | null): Promise<void> {
      if (!format) return;
      await checked.check(format, password || null);
    },
    async start(password: string | null): Promise<boolean> {
      if (!format) return false;
      return importer.start(format, password || null, checked.skipDuplicates, () => {
        source.clear();
        checked.reset();
      });
    },
  };
}
