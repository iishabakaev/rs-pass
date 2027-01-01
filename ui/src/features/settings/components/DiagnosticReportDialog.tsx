import { Trans, useLingui } from "@lingui/react/macro";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/textarea";
import { isMobilePlatform, usePlatform } from "@/lib/platform";
import { useSaveDiagnosticReport } from "../api/diagnostics";

export function DiagnosticReportDialog({
  report,
  onClose,
}: {
  report: string;
  onClose: () => void;
}) {
  const { t } = useLingui();
  const platform = usePlatform();
  const mobile = isMobilePlatform(platform);
  const save = useSaveDiagnosticReport();
  function saveReport(archive: boolean) {
    save.mutate(
      { report, archive },
      {
        onSuccess: (saved) => {
          if (mobile || !saved) return;
          toast.success(archive ? t`Diagnostic archive saved` : t`Diagnostic report saved`);
          onClose();
        },
      },
    );
  }
  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}>
      <DialogContent className="sm:max-w-2xl" showCloseButton={!save.isPending}>
        <DialogHeader>
          <DialogTitle>
            <Trans>Diagnostic report</Trans>
          </DialogTitle>
          <DialogDescription>
            <Trans>Review before sending. Nothing is uploaded automatically.</Trans>
          </DialogDescription>
        </DialogHeader>
        <Textarea
          readOnly
          value={report}
          aria-label={t`Report contents`}
          className="h-[50dvh] min-w-0 resize-none bg-muted font-mono text-xs select-text"
        />
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={save.isPending}>
            <Trans>Cancel</Trans>
          </Button>
          <Button disabled={save.isPending} onClick={() => saveReport(false)}>
            {mobile ? <Trans>Share…</Trans> : <Trans>Save…</Trans>}
          </Button>
          {(mobile || platform === "desktop") && (
            <Button disabled={save.isPending} onClick={() => saveReport(true)}>
              {mobile ? <Trans>Share ZIP…</Trans> : <Trans>Save ZIP…</Trans>}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
