import { Trans } from "@lingui/react/macro";
import { Button } from "@/components/ui/button";

export function RecipientReplacement({
  disabled,
  onReplace,
}: {
  disabled: boolean;
  onReplace: () => void;
}) {
  return (
    <div className="flex flex-col items-start gap-2">
      <p className="text-muted-foreground">
        <Trans>
          Replace the complete recipient list with this vault and every pasted public key. Leave the
          list empty for this vault only. Verify all intended fingerprints in the native
          confirmation. No recipients are retained from the source file.
        </Trans>
      </p>
      <p className="text-muted-foreground">
        <Trans>
          Creates a new file identity and key. References stay unchanged. Old copies remain
          readable; rotate exposed credentials separately.
        </Trans>
      </p>
      <Button variant="outline" disabled={disabled} onClick={onReplace}>
        <Trans>Replace recipients…</Trans>
      </Button>
    </div>
  );
}
