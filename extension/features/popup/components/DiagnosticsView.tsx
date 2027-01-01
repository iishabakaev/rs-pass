import { Trans, useLingui } from "@lingui/react/macro";
import { Button } from "@ui/components/ui/button";
import { Textarea } from "@ui/components/ui/textarea";
import { diagnosticCode } from "@/lib/diagnostic-code";
import { diagnosticText } from "@/lib/diagnostics";
import { useClearDiagnostics, useCopyDebugInfo, useDiagnostics } from "../api/diagnostics";
import { errorCode } from "../error-text";

export function DiagnosticsView({ onBack }: { onBack: () => void }) {
  const { t } = useLingui();
  const report = useDiagnostics();
  const clear = useClearDiagnostics();
  const copy = useCopyDebugInfo();
  const text = report.data ? diagnosticText(report.data) : "";
  const failureCode = diagnosticCode("diagnostics", errorCode(clear.error ?? report.error));
  return (
    <section className="flex flex-col gap-2">
      <Button variant="ghost" size="sm" className="self-start" autoFocus onClick={onBack}>
        <Trans>Back</Trans>
      </Button>
      <h2 className="font-medium">
        <Trans>Diagnostics</Trans>
      </h2>
      <p className="text-muted-foreground">
        <Trans>
          Recent operation and error codes only. No page or item data. Nothing is uploaded.
        </Trans>
      </p>
      <Textarea
        aria-label={t`Debug info`}
        readOnly
        value={text}
        className="h-48 resize-none font-mono text-xs"
      />
      <div className="flex flex-wrap gap-2">
        <Button disabled={!report.data || copy.isPending} onClick={() => copy.mutate(text)}>
          <Trans>Copy debug info</Trans>
        </Button>
        <Button
          variant="outline"
          disabled={!report.data || clear.isPending || copy.isPending}
          onClick={() => {
            copy.reset();
            clear.mutate();
          }}
        >
          <Trans>Clear</Trans>
        </Button>
      </div>
      <p className="min-h-5 text-muted-foreground" role="status">
        {copy.isSuccess && <Trans>Debug info copied</Trans>}
        {clear.isSuccess && !copy.isSuccess && <Trans>Debug info cleared</Trans>}
      </p>
      {(report.isError || clear.isError) && (
        <p role="alert" className="text-destructive">
          <Trans>Could not read debug info. Go back and try again.</Trans>
          {failureCode ? ` [${failureCode}]` : ""}
        </p>
      )}
      {copy.isError && (
        <p role="alert" className="text-destructive">
          <Trans>Could not copy. Select the text and copy it.</Trans>
          {` [${diagnosticCode("diagnostics", "internal")}]`}
        </p>
      )}
    </section>
  );
}
