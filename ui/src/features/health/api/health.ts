import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { backend, type HealthFinding } from "@/lib/backend";

const reportKey = ["health", "report"] as const;

/** Findings name items by index-tier summary only; safe to cache (dropped on lock). */
export const useHealthReport = () =>
  useQuery({ queryKey: reportKey, queryFn: () => backend.healthReport(), staleTime: 0 });

export const useBreachCheck = () => useMutation({ mutationFn: () => backend.healthBreachCheck() });

/** Dismiss (`on`) or restore a finding; stored in the item, so items refetch too. */
export function useDismissFinding() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ item, finding, on }: { item: string; finding: HealthFinding; on: boolean }) =>
      on ? backend.healthDismiss(item, finding) : backend.healthRestore(item, finding),
    onSettled: () => client.invalidateQueries(),
  });
}
