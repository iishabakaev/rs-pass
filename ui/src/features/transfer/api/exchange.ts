import { useQuery } from "@tanstack/react-query";
import { backend } from "@/lib/backend";
import { usePlatform } from "@/lib/platform";

export const exchangeStatusKey = ["transfer", "credential-exchange"] as const;

export function useCredentialExchangeStatus() {
  const ios = usePlatform() === "ios";
  return useQuery({
    queryKey: exchangeStatusKey,
    queryFn: () => backend.credentialExchangeStatus(),
    enabled: ios,
    staleTime: 0,
    refetchOnWindowFocus: true,
  });
}
