import type { VaultSummary } from "@/lib/backend";
import { useVaultList } from "@/lib/vaults";
import { useSyncStatuses } from "../api/sync";

export interface ServerSource {
  url: string;
  vaults: VaultSummary[];
}

export type DirectVault = VaultSummary & { canPairDevice: boolean };

export interface FolderSource {
  path: string;
  vaults: VaultSummary[];
}

/** "Add a device": every vault grouped by where it syncs, so the new device can get them all. */
export function useAddDeviceSources() {
  const vaults = useVaultList();
  const statuses = useSyncStatuses(vaults.map((v) => v.id));
  const folders = new Map<string, VaultSummary[]>();
  const servers = new Map<string, VaultSummary[]>();
  const privateServers: ServerSource[] = [];
  const direct: DirectVault[] = [];
  const nowhere: VaultSummary[] = [];
  vaults.forEach((vault, i) => {
    const status = statuses[i]?.data;
    if (!status) return;
    const add = (map: Map<string, VaultSummary[]>, key: string) =>
      map.set(key, [...(map.get(key) ?? []), vault]);
    if (status.folder) add(folders, status.folder);
    // Two hidden paths under one origin may lead to unrelated vaults.
    if (status.server?.endsWith("/…")) privateServers.push({ url: status.server, vaults: [vault] });
    else if (status.server) add(servers, status.server);
    if (status.p2p) direct.push({ ...vault, canPairDevice: status.p2p.can_pair_device });
    if (!status.folder && !status.server && !status.p2p && !vault.archived) nowhere.push(vault);
  });
  return {
    folders: [...folders].map(([path, v]): FolderSource => ({ path, vaults: v })),
    servers: [...servers]
      .map(([url, v]): ServerSource => ({ url, vaults: v }))
      .concat(privateServers),
    direct,
    nowhere,
  };
}
