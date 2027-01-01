import { Trans } from "@lingui/react/macro";
import { Button } from "@/components/ui/button";

export function FileKeyRotation({
  disabled,
  onRotate,
}: {
  disabled: boolean;
  onRotate: () => void;
}) {
  return (
    <div className="flex flex-col items-start gap-2">
      <p className="text-muted-foreground">
        <Trans>
          Rotation with no pasted keys requires this vault as the only recipient. To retain user or
          service recipients, paste their complete public-key list from a trusted source. The source
          must match this vault and every pasted key exactly. Verify all fingerprints in the native
          confirmation.
        </Trans>
      </p>
      <p className="text-muted-foreground">
        <Trans>
          Creates a fresh file key, keeping the file identity and references unchanged. Old copies
          stay readable; rotate exposed credentials separately.
        </Trans>
      </p>
      <Button variant="outline" disabled={disabled} onClick={onRotate}>
        <Trans>Rotate file key…</Trans>
      </Button>
    </div>
  );
}
