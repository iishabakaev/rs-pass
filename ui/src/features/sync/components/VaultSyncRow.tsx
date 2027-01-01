import { Trans, useLingui } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { BackendError, type SyncStatus } from "@/lib/backend";
import { isAttached, type VaultSyncRowData } from "../hooks/useSyncVaults";
import { DeviceLogErrors } from "./DeviceLogErrors";
import { SyncAttachedPanel } from "./SyncAttachedPanel";
import { SyncSources } from "./SyncSources";

interface VaultSyncRowProps {
  row: VaultSyncRowData;
  open: boolean;
  onToggle: () => void;
  /** Pick only this vault for setup. */
  onSetup: () => void;
}

/** One vault in Settings → Sync: how it syncs, when it last did; details or setup. */
export function VaultSyncRow({ row, open, onToggle, onSetup }: VaultSyncRowProps) {
  const { t } = useLingui();
  const { vault, status, error } = row;
  const name = vault.name;
  const attached = status ? isAttached(status) : false;
  const lastError = status?.last_error
    ? new BackendError(status.last_error.code, status.last_error.diagnostic)
    : null;

  return (
    <li className="flex flex-col gap-3 rounded-lg border p-3">
      <div className="flex flex-wrap items-start gap-2">
        <VaultSyncSummary name={name} status={status} attached={attached} />
        {status && attached && (
          <Button
            variant="outline"
            size="sm"
            aria-expanded={open}
            aria-label={t`Sync details of ${name}`}
            onClick={onToggle}
          >
            {open ? <Trans>Hide</Trans> : <Trans>Details</Trans>}
          </Button>
        )}
        {status && !attached && (
          <Button
            variant="outline"
            size="sm"
            aria-label={t`Set up sync for ${name}`}
            onClick={onSetup}
          >
            <Trans>Set up</Trans>
          </Button>
        )}
      </div>
      <ErrorText error={error ?? lastError} />
      {status && (
        <DeviceLogErrors errors={status.device_errors} transports={status.transport_errors} />
      )}
      {status && attached && open && <SyncAttachedPanel status={status} inRow />}
    </li>
  );
}

interface VaultSyncSummaryProps {
  name: string;
  status: SyncStatus | undefined;
  attached: boolean;
}

function VaultSyncSummary({ name, status, attached }: VaultSyncSummaryProps) {
  const { i18n } = useLingui();
  const lastSync = status?.last_sync
    ? i18n.date(status.last_sync, { dateStyle: "medium", timeStyle: "short" })
    : null;
  return (
    <div className="flex min-w-0 flex-1 flex-col gap-0.5">
      <span className="text-sm font-medium break-words">{name}</span>
      {status && (
        <span className="text-xs break-all text-muted-foreground">
          <SyncSources status={status} />
        </span>
      )}
      {attached && (
        <span className="text-xs text-muted-foreground">
          {lastSync ? <Trans>Last sync: {lastSync}</Trans> : <Trans>Not synced yet</Trans>}
        </span>
      )}
    </div>
  );
}
