import { Trans } from "@lingui/react/macro";
import { useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Section } from "@/components/Section";
import { SectionContent } from "@/components/SectionContent";
import { Button } from "@/components/ui/button";
import { isMobilePlatform, usePlatform } from "@/lib/platform";
import notices from "../../../../../THIRD_PARTY_NOTICES.md?raw";
import { useDiagnosticReport } from "../api/diagnostics";
import { DiagnosticReportDialog } from "./DiagnosticReportDialog";

export function AboutSettings() {
  const mobile = isMobilePlatform(usePlatform());
  const report = useDiagnosticReport();
  const [preview, setPreview] = useState<string>();
  return (
    <Section title={<Trans>About</Trans>}>
      <SectionContent className="flex flex-col items-start gap-3">
        <p className="font-medium">rs-pass</p>
        {report.data && (
          <p className="text-muted-foreground">
            <Trans>Version {report.data.version}</Trans>
          </p>
        )}
        <p className="text-muted-foreground">
          {mobile ? (
            <Trans>Review a diagnostic report, then share it with a bug report.</Trans>
          ) : (
            <Trans>Review a diagnostic report, then save it to send with a bug report.</Trans>
          )}
        </p>
        <Button
          variant="outline"
          className="h-auto min-h-8 max-w-full whitespace-normal text-start"
          disabled={report.isFetching}
          onClick={async () => {
            const result = await report.refetch();
            if (result.isSuccess) setPreview(result.data.text);
          }}
        >
          {mobile ? (
            <Trans>Share diagnostic report…</Trans>
          ) : (
            <Trans>Save diagnostic report…</Trans>
          )}
        </Button>
        <ErrorText error={report.error} />
        <details className="w-full text-sm">
          <summary className="cursor-pointer">
            <Trans>Third-party notices</Trans>
          </summary>
          <pre className="mt-2 select-text whitespace-pre-wrap break-words font-sans text-muted-foreground">
            {report.data ? notices.replace("{version}", report.data.version) : notices}
          </pre>
        </details>
      </SectionContent>
      {preview !== undefined && (
        <DiagnosticReportDialog report={preview} onClose={() => setPreview(undefined)} />
      )}
    </Section>
  );
}
