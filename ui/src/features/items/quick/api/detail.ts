import { useQuery } from "@tanstack/react-query";
import { backend } from "@/lib/backend";

/** Index-tier details of one item (`quick_detail`); under `items`, so item changes refetch it. */
export const useQuickDetail = (id: string) =>
  useQuery({ queryKey: ["items", "quick-detail", id], queryFn: () => backend.quickDetail(id) });
