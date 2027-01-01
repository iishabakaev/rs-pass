import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import { backend, type SyncTransport } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";

/** Sync commands act on one vault of the account, except "sync all" and attach. */
const keys = {
  status: (vault: string) => ["sync", "status", vault] as const,
  devices: (vault: string) => ["sync", "devices", vault] as const,
  usage: (vault: string, server: string) => ["sync", "usage", vault, server] as const,
};

/** Status of every vault in `vaults`, in that order (`undefined` while loading). */
export const useSyncStatuses = (vaults: string[]) =>
  useQueries({
    queries: vaults.map((vault) => ({
      queryKey: keys.status(vault),
      queryFn: () => backend.syncStatus(vault),
      staleTime: 0,
    })),
  });

export const useSyncDevices = (vault: string, enabled: boolean) =>
  useQuery({ queryKey: keys.devices(vault), queryFn: () => backend.syncDevices(vault), enabled });

/** Separate from sync status: unavailable usage never blocks ordinary sync. */
export const useSyncUsage = (vault: string, server: string) =>
  useQuery({
    queryKey: keys.usage(vault, server),
    queryFn: () => backend.syncUsage(vault),
    staleTime: 0,
    retry: false,
  });

/** Any sync may change items, history and health: refetch everything. */
function useRefetchAll() {
  const client = useQueryClient();
  return () => client.invalidateQueries();
}

/** Some vault syncs: enables the header "Sync now". Attach/detach refetch everything. */
export const useAnySyncAttached = () =>
  useQuery({ queryKey: ["sync", "attached"], queryFn: () => backend.syncAnyAttached() });

/** Every attached vault (header "Sync now", Ctrl/Cmd+Shift+S). */
export function useSyncAll() {
  const refetch = useRefetchAll();
  return useMutation({ mutationFn: () => backend.syncNowAll(), onSettled: refetch });
}

export function useSyncNow(vault: string) {
  const refetch = useRefetchAll();
  return useMutation({ mutationFn: () => backend.syncNow(vault), onSettled: refetch });
}

/** One transport for every vault in `vaults`; `null` result: folder picker cancelled. */
export function useSyncAttach() {
  const refetch = useRefetchAll();
  return useSecretAction(async (vaults: string[], transport: SyncTransport) => {
    try {
      return await backend.syncAttach(vaults, transport);
    } finally {
      await refetch();
    }
  });
}

export function useSyncDetach(vault: string, method: string | null) {
  const refetch = useRefetchAll();
  return useMutation({ mutationFn: () => backend.syncDetach(vault, method), onSettled: refetch });
}

/** Another device of the vault: its later changes are refused, the vault keys rotate. The
 * master password stays out of the Query cache. */
export function useSyncRevoke(vault: string) {
  const refetch = useRefetchAll();
  return useSecretAction(async (device: string, password: string) => {
    const devices = await backend.syncRevoke(vault, device, password);
    void refetch();
    return devices;
  });
}

/** Owners: delete the vault and its history from the attached server. */
export function useSyncDeleteFromServer(vault: string) {
  const refetch = useRefetchAll();
  return useMutation({
    mutationFn: (password: string) => backend.syncDeleteFromServer(vault, password),
    onSuccess: refetch,
  });
}
