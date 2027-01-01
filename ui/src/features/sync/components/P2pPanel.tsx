import { Trans } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import type { P2pStatus } from "@/lib/backend";
import { useVaultList } from "@/lib/vaults";
import { useP2pPeers } from "../api/p2p";
import { useSyncAttach } from "../api/sync";
import { P2pSettingsForm } from "./P2pSettingsForm";
import { PairDeviceDialog } from "./PairDeviceDialog";

/** Direct sync of a vault: this device's id, known peer addresses, settings. Pairing: "Add a
 * device". */
export function P2pPanel({ vault, p2p }: { vault: string; p2p: P2pStatus }) {
  const { data: peers = [] } = useP2pPeers(vault);
  const attach = useSyncAttach();
  const summary = useVaultList().find((v) => v.id === vault);
  return (
    <section className="flex flex-col gap-3">
      <dl className="grid gap-1 text-sm">
        <dt className="text-xs text-muted-foreground">
          <Trans>This device's id</Trans>
        </dt>
        <dd className="font-mono text-xs break-all">{p2p.id}</dd>
        <dt className="mt-2 text-xs text-muted-foreground">
          <Trans>Known addresses of other devices</Trans>
        </dt>
        <dd>
          {peers.length === 0 ? (
            <Trans>None yet</Trans>
          ) : (
            <ul className="text-xs">
              {peers.map((p) => (
                <li key={p.id} className="font-mono break-all">
                  {p.id.slice(0, 16)}… {p.addrs.join(", ")}
                </li>
              ))}
            </ul>
          )}
        </dd>
      </dl>
      {summary?.shared && !summary.archived && (
        <PairDeviceDialog vault={vault} name={summary.name} intent="member" />
      )}
      <details className="rounded-lg border p-3">
        <summary className="cursor-pointer text-sm font-medium">
          <Trans>Direct sync settings</Trans>
        </summary>
        <div className="flex flex-col gap-3 pt-3">
          <P2pSettingsForm
            current={p2p}
            pending={attach.pending}
            onSubmit={(choice) => void attach.run([vault], { kind: "p2p", ...choice })}
          />
          <ErrorText error={attach.error} />
        </div>
      </details>
    </section>
  );
}
