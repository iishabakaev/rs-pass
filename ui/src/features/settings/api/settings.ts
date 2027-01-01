import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { backend, type Settings } from "@/lib/backend";
import { settingsQuery } from "@/lib/settings";

export const useSettings = () => useQuery(settingsQuery);

export function useUpdateSettings() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (settings: Settings) => backend.settingsSet(settings),
    onMutate: (settings) => client.setQueryData(settingsQuery.queryKey, settings),
    onSettled: () => client.invalidateQueries({ queryKey: settingsQuery.queryKey }),
  });
}
