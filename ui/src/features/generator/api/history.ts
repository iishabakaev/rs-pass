import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { create } from "zustand";
import { BackendError, backend } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";

const key = ["generator", "history"] as const;
// Synchronous across the generator panel and history, without putting values in mutations.
const useWrites = create(() => 0);

export function useGeneratorHistory() {
  const pending = useWrites() > 0;
  const query = useQuery({
    queryKey: key,
    queryFn: () => backend.generatorHistory(),
    staleTime: 0,
  });
  return { data: pending ? undefined : query.data, error: query.error };
}

function useHistoryWrite() {
  const client = useQueryClient();
  return async (write: () => Promise<unknown>) => {
    useWrites.setState((n) => n + 1);
    try {
      await write().finally(() => client.resetQueries({ queryKey: key }));
    } finally {
      useWrites.setState((n) => n - 1);
    }
  };
}

/** Best effort: a used generated value joins the device-local history (50, newest first). */
export function useRememberGenerated() {
  const change = useHistoryWrite();
  return (value: string) => {
    if (!value) return;
    void change(() => backend.generatorHistoryAdd(value)).catch(() => {});
  };
}

export function useClearGeneratorHistory() {
  const change = useHistoryWrite();
  const { mutateAsync, error, isPending } = useMutation({
    mutationFn: () => backend.generatorHistoryClear(),
  });
  return {
    error,
    isPending,
    // Hide the rows in the click handler, before the mutation function starts.
    mutate: () => void change(() => mutateAsync()).catch(() => {}),
  };
}

export function useHistoryError() {
  const client = useQueryClient();
  return (error: unknown) => {
    if (error instanceof BackendError && error.code === "not_found") {
      void client.resetQueries({ queryKey: key });
    }
    toastError(error);
  };
}
