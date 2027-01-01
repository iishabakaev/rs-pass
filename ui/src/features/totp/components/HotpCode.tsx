import { Trans, useLingui } from "@lingui/react/macro";
import { useId } from "react";
import { toast } from "sonner";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import type { CustomHotpSource } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { useConsumeHotp, useHotpAuthority } from "../api/hotp";

/** The code goes straight from the committed vault revision to the native clipboard. */
export function HotpCode({
  itemId,
  editable,
  source,
}: {
  itemId: string;
  editable: boolean;
  source?: CustomHotpSource;
}) {
  const { t } = useLingui();
  const description = useId();
  const authority = useHotpAuthority(itemId);
  const available = authority.data;
  const allowed =
    editable &&
    !authority.isFetching &&
    !authority.error &&
    available?.current &&
    (source
      ? available.custom.some((other) =>
          source.id !== undefined ? other.id === source.id : other.label === source.label,
        )
      : available.primary);
  const { consume, pending, error } = useConsumeHotp(itemId, source);

  const copy = async () => {
    if (await consume()) {
      toast.success(t`Copied`, { description: t`Clipboard clears automatically.` });
    }
  };

  return (
    <div className="flex max-w-prose flex-col items-start gap-2">
      <Button
        type="button"
        variant="outline"
        className="h-auto whitespace-normal py-2 text-start"
        disabled={!allowed || pending}
        aria-describedby={description}
        onClick={() => copy().catch(toastError)}
      >
        <Trans>Generate and copy next code</Trans>
      </Button>
      <p id={description} className="text-xs text-muted-foreground">
        <Trans>
          Each click saves the next counter before copying. Failed copying may skip a code.
        </Trans>
      </p>
      <ErrorText error={error} />
    </div>
  );
}
