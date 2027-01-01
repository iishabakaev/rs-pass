import { useMutation, useQuery } from "@tanstack/react-query";
import { backend } from "@/lib/backend";

export const useHumanActivity = (vault: string, open: boolean) =>
  useQuery({
    queryKey: ["vault-human-activity", vault],
    queryFn: () => backend.vaultHumanActivity(vault),
    enabled: open,
    refetchInterval: open ? 5_000 : false,
  });

export const useTravelActive = () =>
  useQuery({ queryKey: ["vault-travel-active"], queryFn: () => backend.vaultTravelActive() });

export const useSetTravel = () =>
  useMutation({
    mutationFn: ({ ids, password }: { ids: string[]; password: string }) =>
      backend.vaultTravelSet(ids, password),
  });
