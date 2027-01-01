import { type QueryClient, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect } from "react";
import { backend } from "@/lib/backend";
import { clearVaultCache } from "@/lib/query-client";
import { setVaultStatus, vaultStatusQuery } from "../api/status";

const forgetting = new WeakMap<QueryClient, Promise<void>>();

/**
 * Once per lock: the Lock button and the backend's locked event (which a manual lock raises
 * too) both land here. A second pass after the lock screen mounted would cancel its first
 * queries (biometric status) and leave it blank.
 */
export function forgetVault(client: QueryClient): Promise<void> {
  const status = client.getQueryData(vaultStatusQuery.queryKey);
  if (status === "uninitialized") return Promise.resolve();
  // A stale focus or unlock reply must not reopen the screen after Lock.
  if (status === "locked")
    return client.cancelQueries({ queryKey: vaultStatusQuery.queryKey, exact: true });
  const running = forgetting.get(client);
  if (running) return running;
  const done = clearVaultCache(client, vaultStatusQuery.queryKey)
    .then(() => setVaultStatus(client, "locked"))
    .finally(() => forgetting.delete(client));
  forgetting.set(client, done);
  return done;
}

export function useLockVault(): () => Promise<void> {
  const client = useQueryClient();
  return useCallback(async () => {
    await backend.vaultLock();
    await forgetVault(client);
  }, [client]);
}

/** Drops cached vault data when the backend locks on its own (idle, OS sleep). */
export function useLockedEvent(): void {
  const client = useQueryClient();
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let active = true;
    void backend
      .onLocked(() => void forgetVault(client))
      .then((stop) => {
        if (active) unlisten = stop;
        else stop();
      });
    return () => {
      active = false;
      unlisten?.();
    };
  }, [client]);
}
