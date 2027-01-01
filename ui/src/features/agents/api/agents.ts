import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type AgentSettings, backend } from "@/lib/backend";

const keys = {
  settings: ["agents", "settings"] as const,
  log: ["agents", "log"] as const,
};

export const useAgentSettings = () =>
  useQuery({ queryKey: keys.settings, queryFn: () => backend.agentsSettings(), staleTime: 0 });

/** Uses happen in native dialogs outside the webview: fetched fresh each time the section opens. */
export const useAgentLog = () =>
  useQuery({ queryKey: keys.log, queryFn: () => backend.agentsLog(), staleTime: 0 });

type AgentChoice = Pick<AgentSettings, "enabled" | "vaults" | "approval_minutes">;

export function useSetAgentSettings() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (next: AgentChoice) =>
      backend.agentsSet(next.enabled, next.vaults, next.approval_minutes),
    onSuccess: (settings) => client.setQueryData(keys.settings, settings),
  });
}

export function useClearAgentLog() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: () => backend.agentsLogClear(),
    onSuccess: () => client.setQueryData(keys.log, []),
  });
}
