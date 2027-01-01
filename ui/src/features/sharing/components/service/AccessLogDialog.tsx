import { Trans, useLingui } from "@lingui/react/macro";
import { DownloadIcon } from "lucide-react";
import { type ReactNode, useId } from "react";
import { ErrorText } from "@/components/ErrorText";
import { OptionSelect } from "@/components/OptionSelect";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useExportAccessLog } from "../../api/service";
import {
  type AccessLogView,
  type Period,
  type ReaderFilter,
  useAccessLogView,
} from "../../hooks/useAccessLog";
import { AccessLogTable } from "./AccessLogTable";

interface Props {
  vault: string;
  name: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

export function AccessLogDialog({ vault, name, open, onOpenChange }: Props) {
  const { t } = useLingui();
  const id = useId();
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>
            <Trans>Access log: {name}</Trans>
          </DialogTitle>
          <DialogDescription>
            <Trans>
              Reads recorded by the sync server: who, when, from which IP, which items. Names and
              titles are resolved on this device; the server sees neither.
            </Trans>
          </DialogDescription>
        </DialogHeader>
        {open && <AccessLogBody vault={vault} labelId={id} label={t`Search`} />}
      </DialogContent>
    </Dialog>
  );
}

/** Mounted only while open: the log loads on demand. */
function AccessLogBody({
  vault,
  labelId,
  label,
}: {
  vault: string;
  labelId: string;
  label: string;
}) {
  const view = useAccessLogView(vault);
  const exportCsv = useExportAccessLog(vault);
  const file = exportCsv.data;
  return (
    <div className="flex flex-col gap-3">
      <AccessLogFilters view={view} labelId={labelId} label={label} />
      <ErrorText error={view.log.error ?? exportCsv.error} />
      {view.log.isPending ? (
        <p className="text-sm text-muted-foreground">
          <Trans>Loading…</Trans>
        </p>
      ) : (
        <AccessLogTable rows={view.rows} readerName={view.readerName} />
      )}
      <div className="flex items-center justify-end gap-3">
        <p role="status" className="text-sm text-muted-foreground">
          {file && <Trans>Saved as {file}</Trans>}
        </p>
        <Button variant="outline" onClick={() => exportCsv.mutate(view.since)}>
          <DownloadIcon />
          <Trans>Export CSV</Trans>
        </Button>
      </div>
    </div>
  );
}

function AccessLogFilters({
  view,
  labelId,
  label,
}: {
  view: AccessLogView;
  labelId: string;
  label: string;
}) {
  const { t } = useLingui();
  const periods: { value: Period; label: string }[] = [
    { value: "day", label: t`Last 24 hours` },
    { value: "week", label: t`Last 7 days` },
    { value: "month", label: t`Last 30 days` },
  ];
  const readers: { value: ReaderFilter; label: string }[] = [
    { value: "all", label: t`Everyone` },
    { value: "you", label: t`You` },
    { value: "service", label: t`Service accounts` },
    { value: "member", label: t`Members` },
  ];
  return (
    <div className="grid gap-2 sm:grid-cols-3">
      <FilterSelect
        id={`${labelId}-period`}
        label={<Trans>Period</Trans>}
        value={view.period}
        options={periods}
        onChange={view.setPeriod}
      />
      <FilterSelect
        id={`${labelId}-reader`}
        label={<Trans>Reader</Trans>}
        value={view.reader}
        options={readers}
        onChange={view.setReader}
      />
      <div className="flex flex-col gap-1">
        <Label htmlFor={`${labelId}-search`}>{label}</Label>
        <Input
          id={`${labelId}-search`}
          type="search"
          value={view.search}
          onChange={(e) => view.setSearch(e.target.value)}
        />
      </div>
    </div>
  );
}

interface FilterSelectProps<T extends string> {
  id: string;
  label: ReactNode;
  value: T;
  options: { value: T; label: string }[];
  onChange: (value: T) => void;
}

function FilterSelect<T extends string>({
  id,
  label,
  value,
  options,
  onChange,
}: FilterSelectProps<T>) {
  return (
    <div className="flex flex-col gap-1">
      <Label id={id}>{label}</Label>
      <OptionSelect labelledBy={id} value={value} options={options} onChange={onChange} />
    </div>
  );
}
