import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { backend, type TotpSetup, type TotpSetupTarget } from "@/lib/backend";

const all = ["totp-setup"] as const;
type Displayed = TotpSetup & { deadline: number };

/** A separate key per received event keeps delayed search results from reviving an old link. */
export const useTotpSetup = (query: string, event: number) =>
  useQuery({
    queryKey: [...all, event, query] as const,
    queryFn: async (): Promise<Displayed | null> => {
      const pending = await backend.totpSetupPending(query || null);
      return pending && { ...pending, deadline: Date.now() + pending.remaining_ms };
    },
    placeholderData: (previous, previousQuery) =>
      previousQuery?.queryKey[1] === event ? previous : undefined,
    gcTime: 0,
    staleTime: 0,
  });

type Decision = { requestId: string; target: TotpSetupTarget | null; replace: boolean };

export function useSetupDecision() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ requestId, target, replace }: Decision) =>
      backend.totpSetupApply(requestId, target, replace),
    retry: false,
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["items"] });
    },
  });
}

export const useCancelTotpSetup = () =>
  useMutation({
    mutationFn: (id: string) => backend.totpSetupCancel(id),
    retry: false,
  });
