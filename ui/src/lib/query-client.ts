import { hashKey, QueryClient, type QueryKey } from "@tanstack/react-query";

export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      // Native IPC works offline. Rust handles connectivity for commands that contact a peer.
      queries: {
        networkMode: "always",
        retry: false,
        refetchOnWindowFocus: false,
        staleTime: 30_000,
      },
      mutations: { networkMode: "always" },
    },
  });
}

/** Drops every cached vault read except `keep`; call on lock. */
export async function clearVaultCache(client: QueryClient, keep: QueryKey): Promise<void> {
  await client.cancelQueries();
  const kept = hashKey(keep);
  client.removeQueries({ predicate: (query) => query.queryHash !== kept });
  client.getMutationCache().clear();
}
