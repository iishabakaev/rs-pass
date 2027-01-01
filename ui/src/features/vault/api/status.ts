import { type QueryClient, queryOptions, useQuery } from "@tanstack/react-query";
import { backend, type VaultStatus } from "@/lib/backend";

export const vaultStatusQuery = queryOptions({
  queryKey: ["vault", "status"],
  queryFn: () => backend.vaultStatus(),
  staleTime: Number.POSITIVE_INFINITY,
});

export const useVaultStatus = () => useQuery(vaultStatusQuery);

/** Another window may have unlocked. First run owns its status until the kit is dismissed. */
export function refreshLockScreen(client: QueryClient): void {
  const { queryKey } = vaultStatusQuery;
  if (client.getQueryData(queryKey) === "locked") {
    void client.refetchQueries({ queryKey, exact: true, type: "active" });
  }
}

export function setVaultStatus(client: QueryClient, status: VaultStatus): void {
  client.setQueryData(vaultStatusQuery.queryKey, status);
}
