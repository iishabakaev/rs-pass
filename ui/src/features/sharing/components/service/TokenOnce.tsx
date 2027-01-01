import { Trans, useLingui } from "@lingui/react/macro";
import { CopyIcon } from "lucide-react";
import { useState } from "react";
import { IconButton } from "@/components/IconButton";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { useClipboard } from "@/lib/clipboard";

/** A service account token: shown once, never stored by the app. */
export function TokenOnce({ token, onDone }: { token: string; onDone: () => void }) {
  const { t } = useLingui();
  const { copyValue } = useClipboard();
  const [stored, setStored] = useState(false);
  return (
    <div className="flex flex-col gap-3">
      <p role="alert" className="rounded-lg border border-destructive p-3 text-sm">
        <Trans>
          Shown once: rs-pass keeps no copy. Whoever holds this token reads the vaults it lists,
          with its role. Put it in your CI or cluster secrets now, never in a repository.
        </Trans>
      </p>
      <div className="flex items-start gap-1">
        <code className="max-h-28 min-w-0 flex-1 overflow-y-auto rounded border bg-muted p-2 font-mono text-xs break-all">
          {token}
        </code>
        <IconButton
          variant="ghost"
          size="icon"
          label={t`Copy token`}
          onClick={() => copyValue(token)}
        >
          <CopyIcon />
        </IconButton>
      </div>
      <Label className="flex items-center gap-2">
        <Checkbox checked={stored} onCheckedChange={setStored} />
        <Trans>I stored the token</Trans>
      </Label>
      <Button className="self-end" disabled={!stored} onClick={onDone}>
        <Trans>Done</Trans>
      </Button>
    </div>
  );
}
