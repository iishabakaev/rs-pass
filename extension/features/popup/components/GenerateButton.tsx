import { Trans, useLingui } from "@lingui/react/macro";
import { Button } from "@ui/components/ui/button";
import { useGenerate } from "../api/bridge-queries";
import { errorCode, errorText } from "../error-text";

/** New password on the desktop clipboard (concealed, auto-cleared), by the app's generator
 * defaults; the outcome goes to `onNotice`. */
export function GenerateButton({ onNotice }: { onNotice: (text: string) => void }) {
  const { t } = useLingui();
  const generate = useGenerate();
  return (
    <Button
      variant="outline"
      size="sm"
      aria-busy={generate.isPending}
      disabled={generate.isPending}
      onClick={() =>
        generate.mutate(undefined, {
          onSuccess: () => onNotice(t`Strong password copied. The clipboard clears itself.`),
          onError: (err) => onNotice(errorText(errorCode(err), "generate")),
        })
      }
    >
      <Trans>Generate and copy password</Trans>
    </Button>
  );
}
