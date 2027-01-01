import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type BiometricStatus, backend } from "@/lib/backend";

const key = ["biometric", "status"] as const;

export const useBiometricStatus = () =>
  useQuery({ queryKey: key, queryFn: () => backend.biometricStatus(), staleTime: 0 });

export function useSetBiometricStatus() {
  const client = useQueryClient();
  return (status: BiometricStatus) => client.setQueryData(key, status);
}

export function useDisableBiometric() {
  const setStatus = useSetBiometricStatus();
  return useMutation({ mutationFn: () => backend.biometricDisable(), onSuccess: setStatus });
}

/** Status changes after a failed check (invalidated, too many failures). */
export function useRefreshBiometricStatus() {
  const client = useQueryClient();
  return () => client.invalidateQueries({ queryKey: key });
}

/** Right after vault creation: no master password again (once, within minutes). */
export function useEnableBiometricNewVault() {
  const setStatus = useSetBiometricStatus();
  return useMutation({
    mutationFn: () => backend.biometricEnableNewVault(),
    onSuccess: setStatus,
  });
}

/** "Ask for master password periodically": days since the last password unlock, 0 = off. */
export function useSetPasswordReminder() {
  const setStatus = useSetBiometricStatus();
  return useMutation({
    mutationFn: (days: number) => backend.biometricSetPasswordReminder(days),
    onSuccess: setStatus,
  });
}
