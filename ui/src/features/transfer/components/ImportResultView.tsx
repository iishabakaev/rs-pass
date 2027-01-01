import { Plural, Trans } from "@lingui/react/macro";
import { CircleCheckIcon } from "lucide-react";
import type { ImportResult } from "@/lib/backend";
import { WarningList } from "./WarningList";

export function ImportResultView({ result }: { result: ImportResult }) {
  const { added, trashed, skipped, passkeys_added, warnings } = result;
  return (
    <div role="status" className="flex flex-col gap-3 rounded-lg border bg-muted/40 p-4 text-sm">
      <p className="flex items-center gap-2 font-medium">
        <CircleCheckIcon aria-hidden className="size-4 text-success" />
        <Plural value={added} one="Imported # item" other="Imported # items" />
        {trashed > 0 && (
          <span className="font-normal text-muted-foreground">
            <Trans>({trashed} in trash)</Trans>
          </span>
        )}
      </p>
      {skipped > 0 && (
        <p className="text-muted-foreground">
          <Plural value={skipped} one="# duplicate skipped" other="# duplicates skipped" />
          {passkeys_added > 0 && (
            <>
              {", "}
              <Plural
                value={passkeys_added}
                one="# passkey of them added to the matching login"
                other="# passkeys of them added to the matching logins"
              />
            </>
          )}
        </p>
      )}
      <WarningList warnings={warnings} />
    </div>
  );
}
