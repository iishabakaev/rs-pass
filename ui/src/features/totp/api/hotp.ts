import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef } from "react";
import { backend, type CustomHotpSource } from "@/lib/backend";

const authorityKey = (id: string) => ["sync", "hotp-authority", id] as const;

export function useHotpAuthority(itemId: string) {
  return useQuery({
    queryKey: authorityKey(itemId),
    queryFn: () => backend.totpHotpAuthority(itemId),
    staleTime: 0,
  });
}

export function useTransferHotp(itemId: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (device: string) => backend.totpTransferHotp(itemId, device),
    networkMode: "always",
    retry: false,
    onSettled: () =>
      Promise.all([
        client.invalidateQueries({ queryKey: ["items"] }),
        client.invalidateQueries({ queryKey: authorityKey(itemId) }),
      ]),
  });
}

/** Explicit consumption only. Clipboard delivery can fail after the counter was committed. */
export function useConsumeHotp(itemId: string, source?: CustomHotpSource) {
  const client = useQueryClient();
  const inFlight = useRef(false);
  const mutation = useMutation({
    mutationFn: () =>
      source ? backend.totpConsumeCustomHotp(itemId, source) : backend.totpConsumeHotp(itemId),
    networkMode: "always",
    retry: false,
    onSettled: () =>
      Promise.all([
        client.invalidateQueries({ queryKey: ["items"] }),
        client.invalidateQueries({ queryKey: authorityKey(itemId) }),
      ]),
  });

  async function consume() {
    if (inFlight.current) return false;
    inFlight.current = true;
    try {
      await mutation.mutateAsync();
      return true;
    } finally {
      inFlight.current = false;
    }
  }

  return { consume, pending: mutation.isPending, error: mutation.error };
}
