import { Trans, useLingui } from "@lingui/react/macro";
import { CopyIcon, RefreshCwIcon } from "lucide-react";
import { useState } from "react";
import { IconButton } from "@/components/IconButton";
import { Button } from "@/components/ui/button";
import type { SyncStatus } from "@/lib/backend";
import { useClipboard } from "@/lib/clipboard";
import { useFolderSources } from "@/lib/folder-sources";
import { useVaultList } from "@/lib/vaults";
import { useSyncNow } from "../api/sync";
import { ConflictList } from "./ConflictList";
import { DeleteFromServerButton } from "./DeleteFromServerButton";
import { DetachSyncButton } from "./DetachSyncButton";
import { DeviceList } from "./DeviceList";
import { P2pPanel } from "./P2pPanel";
import { ServerUsage } from "./ServerUsage";
import { SyncSetup } from "./SyncSetup";
import { SyncSources } from "./SyncSources";
import type { Transport } from "./TransportTabs";

interface SyncAttachedPanelProps {
  status: SyncStatus;
  inRow?: boolean;
}

/**
 * Where the vault syncs, when it last did, and what to do about it. `inRow`: under a vault row
 * that already shows where and when.
 */
export function SyncAttachedPanel({ status, inRow = false }: SyncAttachedPanelProps) {
  const vault = status.vault_id;
  const [adding, setAdding] = useState(false);
  const sources = useFolderSources();
  const folder = sources.icloud || sources.picker;
  const configured: Transport[] = [];
  if (status.folder) configured.push("folder");
  if (status.server) configured.push("server");
  if (status.p2p) configured.push("direct");
  const canAdd = (!status.folder && folder) || !status.server || !status.p2p;

  const now = useSyncNow(vault);
  const summary = useVaultList().find((v) => v.id === vault);
  const owner = summary?.role === "owner" && !summary.archived;

  return (
    <>
      <dl className="grid gap-1 text-sm">
        {!inRow && (
          <>
            <dt className="text-xs text-muted-foreground">
              <Trans>Sync</Trans>
            </dt>
            <dd className="mb-2 text-xs break-all">
              <SyncSources status={status} />
            </dd>
          </>
        )}
        {(status.server || status.folder) && (
          <VaultIdEntry vault={status.vault_id} name={summary?.name} />
        )}
        {!inRow && <LastSyncEntry lastSyncAt={status.last_sync} />}
      </dl>
      <div className="flex flex-wrap gap-2">
        <Button variant="outline" disabled={now.isPending} onClick={() => now.mutate()}>
          <RefreshCwIcon className={now.isPending ? "animate-spin" : undefined} />
          <Trans>Sync now</Trans>
        </Button>
        {canAdd && summary && (
          <Button variant="outline" aria-expanded={adding} onClick={() => setAdding(!adding)}>
            {adding ? <Trans>Cancel</Trans> : <Trans>Add sync method…</Trans>}
          </Button>
        )}
        {configured.length === 1 ? (
          <DetachSyncButton vault={vault} />
        ) : (
          configured.map((method) => (
            <DetachSyncButton
              key={method}
              vault={vault}
              method={method === "direct" ? "p2p" : method}
            />
          ))
        )}
        {status.server && owner && summary && (
          <DeleteFromServerButton vault={vault} name={summary.name} />
        )}
      </div>
      {adding && canAdd && summary && (
        <SyncSetup
          vaults={[summary]}
          selected={[vault]}
          named={false}
          folder={folder}
          configured={configured}
          onAttached={() => setAdding(false)}
        />
      )}
      {status.p2p && <P2pPanel vault={vault} p2p={status.p2p} />}
      {status.server && <ServerUsage vault={vault} server={status.server} />}
      <ConflictList conflicts={status.conflicts} />
      <DeviceList vault={vault} revocable={summary?.shared === false} />
    </>
  );
}

function VaultIdEntry({ vault, name }: { vault: string; name: string | undefined }) {
  const { t } = useLingui();
  const { copyValue } = useClipboard();
  return (
    <>
      <dt className="text-xs text-muted-foreground">
        <Trans>Vault ID (other devices join with it)</Trans>
      </dt>
      <dd className="flex items-center gap-1">
        <span className="font-mono text-xs break-all">{vault}</span>
        <IconButton
          variant="ghost"
          size="icon"
          label={name ? t`Copy vault ID of ${name}` : t`Copy vault ID`}
          onClick={() => copyValue(vault)}
        >
          <CopyIcon />
        </IconButton>
      </dd>
    </>
  );
}

function LastSyncEntry({ lastSyncAt }: { lastSyncAt: SyncStatus["last_sync"] }) {
  const { i18n } = useLingui();
  const lastSync = lastSyncAt
    ? i18n.date(lastSyncAt, { dateStyle: "medium", timeStyle: "short" })
    : null;
  return (
    <>
      <dt className="mt-2 text-xs text-muted-foreground">
        <Trans>Last sync</Trans>
      </dt>
      <dd>{lastSync ?? <Trans>Not yet</Trans>}</dd>
    </>
  );
}
