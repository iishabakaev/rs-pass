import { Trans } from "@lingui/react/macro";
import { Button } from "@ui/components/ui/button";
import type { ErrorCode } from "@/lib/bridge/protocol";
import { diagnosticCode } from "@/lib/diagnostic-code";

export function NotRunningView({
  autoFocus,
  code,
  onRetry,
}: {
  autoFocus: boolean;
  code: ErrorCode;
  onRetry: () => void;
}) {
  return (
    <section className="flex flex-col gap-2">
      {code === "host_missing" ? (
        <p>
          <Trans>
            The browser bridge is not installed. In the rs-pass desktop app open Settings → Browser
            extension and install it, then restart the browser.
          </Trans>
        </p>
      ) : (
        <p>
          <Trans>The rs-pass desktop app is not running. Start rs-pass, then try again.</Trans>
        </p>
      )}
      <p className="font-mono text-xs">{diagnosticCode("status", code)}</p>
      <Button autoFocus={autoFocus} onClick={onRetry}>
        <Trans>Try again</Trans>
      </Button>
    </section>
  );
}
