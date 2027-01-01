import { Plural, Trans, useLingui } from "@lingui/react/macro";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import type { ImportPreviewResult, ItemKind } from "@/lib/backend";
import { WarningList } from "./WarningList";

function KindCount({ kind, count }: { kind: ItemKind; count: number }) {
  switch (kind) {
    case "login":
      return <Plural value={count} one="# login" other="# logins" />;
    case "note":
      return <Plural value={count} one="# secure note" other="# secure notes" />;
    case "card":
      return <Plural value={count} one="# card" other="# cards" />;
    case "identity":
      return <Plural value={count} one="# identity" other="# identities" />;
    case "totp":
      return <Plural value={count} one="# one-time password" other="# one-time passwords" />;
    case "ssh_key":
      return <Plural value={count} one="# SSH key" other="# SSH keys" />;
    case "age_key":
      return <Plural value={count} one="# age key" other="# age keys" />;
    case "bank_account":
      return <Plural value={count} one="# bank account" other="# bank accounts" />;
    case "software_license":
      return <Plural value={count} one="# software license" other="# software licenses" />;
    case "api_credential":
      return <Plural value={count} one="# API credential" other="# API credentials" />;
    case "id_document":
      return <Plural value={count} one="# Identity document" other="# Identity documents" />;
    case "wifi":
      return <Plural value={count} one="# Wi-Fi network" other="# Wi-Fi networks" />;
    case "crypto_wallet":
      return <Plural value={count} one="# crypto wallet" other="# crypto wallets" />;
    case "openbao_credential":
      return <Plural value={count} one="# OpenBao credential" other="# OpenBao credentials" />;
  }
}

interface ImportPreviewViewProps {
  preview: ImportPreviewResult;
  received?: boolean;
  skipDuplicates: boolean;
  onSkipDuplicates: (skip: boolean) => void;
}

/** What the file would add, before anything is written. */
export function ImportPreviewView({
  preview,
  received,
  skipDuplicates,
  onSkipDuplicates,
}: ImportPreviewViewProps) {
  const { t } = useLingui();
  const { total, trashed, duplicates } = preview;
  return (
    <section
      aria-label={t`Import preview`}
      className="flex flex-col gap-3 rounded-lg border bg-muted/40 p-4 text-sm"
    >
      <p className="font-medium">
        {received ? (
          <Plural value={total} one="# item received" other="# items received" />
        ) : (
          <Plural value={total} one="# item in the file" other="# items in the file" />
        )}
        {trashed > 0 && (
          <span className="font-normal text-muted-foreground">
            {" "}
            <Trans>({trashed} go to trash)</Trans>
          </span>
        )}
      </p>
      <ul className="flex flex-wrap gap-x-4 gap-y-1 text-muted-foreground">
        {preview.by_kind.map(({ kind, count }) => (
          <li key={kind}>
            <KindCount kind={kind} count={count} />
          </li>
        ))}
      </ul>
      {duplicates.length > 0 && (
        <DuplicateList
          duplicates={duplicates}
          passkeys={preview.passkeys_to_add}
          skipDuplicates={skipDuplicates}
          onSkipDuplicates={onSkipDuplicates}
        />
      )}
      <WarningList warnings={preview.warnings} />
    </section>
  );
}

/** `passkeys`: new passkeys of the duplicates, added to the logins they match when skipped. */
function DuplicateList({
  duplicates,
  passkeys,
  skipDuplicates,
  onSkipDuplicates,
}: Omit<ImportPreviewViewProps, "preview"> & {
  duplicates: ImportPreviewResult["duplicates"];
  passkeys: number;
}) {
  const dupes = duplicates.length;
  return (
    <div className="flex flex-col gap-2">
      <p>
        <Plural
          value={dupes}
          one="# item is already in the vault (a login with the same site and username, or identical in every field):"
          other="# items are already in the vault (logins with the same site and username, or identical in every field):"
        />
      </p>
      <ul className="max-h-40 list-disc overflow-y-auto pl-5 text-muted-foreground">
        {duplicates.map((d, i) => (
          // Titles repeat (the same item several times in a file): the list is fixed per preview.
          <li key={i}>
            {d.title}
            {d.existing_id === null && (
              <span>
                {" "}
                received ? <Trans>(twice in the transfer)</Trans> :{" "}
                <Trans>(twice in the file)</Trans>
              </span>
            )}
          </li>
        ))}
      </ul>
      <Label className="flex items-center gap-2 font-normal">
        <Checkbox checked={skipDuplicates} onCheckedChange={onSkipDuplicates} />
        <Trans>Skip duplicates</Trans>
      </Label>
      {skipDuplicates && passkeys > 0 && (
        <p className="text-muted-foreground">
          <Plural
            value={passkeys}
            one="Their # new passkey will be added to the matching login."
            other="Their # new passkeys will be added to the matching logins."
          />
        </p>
      )}
    </div>
  );
}
