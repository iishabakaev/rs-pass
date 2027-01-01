import { Trans } from "@lingui/react/macro";
import type { SyncStatus } from "@/lib/backend";

export function SyncSources({ status: { p2p, server, folder } }: { status: SyncStatus }) {
  if (!folder && !server && !p2p) return <Trans>Not syncing</Trans>;
  return (
    <span className="flex flex-col gap-1">
      {folder && (
        <span>
          <Trans>
            Folder: <span className="font-mono">{folder}</span>
          </Trans>
        </span>
      )}
      {server && (
        <span>
          <Trans>
            Server: <span className="font-mono">{server}</span>
          </Trans>
        </span>
      )}
      {p2p && (
        <span>
          <Trans>Direct (P2P)</Trans>
        </span>
      )}
    </span>
  );
}
