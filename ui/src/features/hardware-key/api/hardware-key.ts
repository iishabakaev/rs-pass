import { useQuery, useQueryClient } from "@tanstack/react-query";
import { backend } from "@/lib/backend";

const statusKey = ["hardware-key", "status"] as const;

export function useHardwareKeyStatus(enabled = true) {
  return useQuery({
    queryKey: statusKey,
    queryFn: () => backend.hardwareKeyStatus(),
    enabled,
    refetchOnWindowFocus: "always",
  });
}

export function useRefreshHardwareKeyStatus() {
  const client = useQueryClient();
  return () => client.invalidateQueries({ queryKey: statusKey });
}
