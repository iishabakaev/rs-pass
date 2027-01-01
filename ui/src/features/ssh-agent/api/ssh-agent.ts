import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { backend } from "@/lib/backend";

export const sshAgentStatusKey = ["ssh-agent", "status"] as const;

export const useSshAgentStatus = () =>
  useQuery({ queryKey: sshAgentStatusKey, queryFn: () => backend.sshAgentStatus(), staleTime: 0 });

export function useSetSshAgentEnabled() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (enabled: boolean) => backend.sshAgentSetEnabled(enabled),
    onSuccess: (status) => client.setQueryData(sshAgentStatusKey, status),
  });
}
