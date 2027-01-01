import { skipToken, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { backend } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";
import { vaultKeys } from "@/lib/vaults";

function useVaultsMutation<V, R>(fn: (vars: V) => Promise<R>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: () => client.invalidateQueries({ queryKey: vaultKeys.list }),
  });
}

export const useAddVault = () => useVaultsMutation((name: string) => backend.vaultAdd(name));

export const useRenameVault = () =>
  useVaultsMutation(({ id, name }: { id: string; name: string }) => backend.vaultRename(id, name));

/** Deletes a vault from this device (master password); everything refetches. */
export function useDeleteVault() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ id, password }: { id: string; password: string }) =>
      backend.vaultDelete(id, password),
    onSuccess: () => client.invalidateQueries(),
  });
}

/** Writes an encrypted copy of one vault to a file picked in the app; resolves to its name. */
export const useBackupVault = () =>
  useMutation({ mutationFn: (id: string) => backend.vaultBackup(id) });

/** The sync event handler invalidates this key even when a round changes no items. */
const restoreKey = (id?: string) => ["sync", "restore", id] as const;

export function useRestoreVault() {
  const client = useQueryClient();
  const [done, setDone] = useState<Awaited<ReturnType<typeof backend.vaultRestore>>>(null);
  const action = useSecretAction(async (password: string) => {
    const restored = await backend.vaultRestore(password);
    if (!restored) return;
    client.setQueryData(restoreKey(restored.vault_id), restored.status);
    setDone(restored);
    void client.invalidateQueries();
  });
  const status = useQuery({
    queryKey: restoreKey(done?.vault_id),
    queryFn: done ? () => backend.vaultRestoreStatus(done.vault_id) : skipToken,
    staleTime: 0,
    gcTime: 0,
  });
  return { ...action, done, status: status.isError ? null : (status.data ?? done?.status) };
}
