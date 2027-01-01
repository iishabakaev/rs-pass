import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { backend } from "@/lib/backend";

export interface P2pChoice {
  /** `null`: no relay; `"n0"`: public n0 relays; else a self-hosted relay URL. */
  relay: string | null;
  mdns: boolean;
}

export const useP2pPeers = (vault: string) =>
  useQuery({ queryKey: ["sync", "p2p-peers", vault], queryFn: () => backend.p2pPeers(vault) });

export const useP2pDiscoverySupported = () =>
  useQuery({
    queryKey: ["sync", "p2p-discovery-supported"],
    queryFn: () => backend.p2pDiscoverySupported(),
    staleTime: Number.POSITIVE_INFINITY,
  }).data ?? false;

/** Unlocked account, codes confirmed: the paired vault joins it (no password). Refetch all. */
export function useP2pJoinVault(mode: "account" | "member" | "device") {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async () =>
      mode === "member"
        ? { joined: [await backend.p2pJoinMember()], failed: [], present: 0, foreign: 0 }
        : backend.p2pJoinVaults(),
    onSettled: () => client.invalidateQueries(),
  });
}
