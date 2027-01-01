import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { backend } from "@/lib/backend";
import { scopedItem } from "./items";

/** Under `["items"]`: any item change (Undo included) lists the groups again. */
const duplicatesKey = ["items", "duplicates"] as const;

/** Groups of identical items as index-tier summaries; contents are compared in Rust. */
export const useDuplicateGroups = () =>
  useQuery({
    queryKey: duplicatesKey,
    queryFn: () => backend.itemDuplicates(),
    select: (groups) => groups.map((group) => ({ ...group, items: group.items.map(scopedItem) })),
    staleTime: 0,
  });

/** Per group (ids as listed): the newest item stays, the others go to trash. */
export function useResolveDuplicates() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (groups: string[][]) => backend.itemDuplicatesResolve(groups),
    onSettled: () => client.invalidateQueries(),
  });
}
