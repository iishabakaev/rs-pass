import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type AutofillInfo, backend } from "@/lib/backend";
import { autofillInfoQuery } from "@/lib/platform";
import { vaultKeys } from "@/lib/vaults";

export const useAutofillInfo = () => useQuery(autofillInfoQuery);

export function useOpenAutofillSettings() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: () => backend.autofillOpenSettings(),
    onSettled: () => client.invalidateQueries({ queryKey: autofillInfoQuery.queryKey }),
  });
}

export function useSetSuggestLocked() {
  const client = useQueryClient();
  const key = autofillInfoQuery.queryKey;
  return useMutation({
    mutationFn: (enabled: boolean) => backend.autofillSetSuggestLocked(enabled),
    onMutate: (enabled) =>
      client.setQueryData(
        key,
        (info?: AutofillInfo) => info && { ...info, suggest_locked: enabled },
      ),
    onSettled: () => client.invalidateQueries({ queryKey: key }),
  });
}

/** One vault in or out of locked suggestions on this device. */
export function useSetVaultSuggestLocked() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (v: { vault: string; enabled: boolean }) =>
      backend.vaultSetSuggestWhileLocked(v.vault, v.enabled),
    onSettled: () => client.invalidateQueries({ queryKey: vaultKeys.list }),
  });
}
