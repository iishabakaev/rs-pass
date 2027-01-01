import { Plural, useLingui } from "@lingui/react/macro";
import type { ImportResult } from "@/lib/backend";
import { warningMessage } from "../import-warnings";

/** Per-item import/export warnings; renders nothing when empty. */
export function WarningList({ warnings }: { warnings: ImportResult["warnings"] }) {
  const { i18n } = useLingui();
  const count = warnings.length;
  if (count === 0) return null;
  return (
    <div className="flex flex-col gap-1">
      <p className="text-muted-foreground">
        <Plural value={count} one="# warning" other="# warnings" />
      </p>
      <ul className="max-h-48 list-disc overflow-y-auto pl-5">
        {warnings.map((w, i) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: warnings have no identity
          <li key={i}>
            <span className="font-medium">{w.item}</span>: {warningMessage(i18n, w)}
          </li>
        ))}
      </ul>
    </div>
  );
}
