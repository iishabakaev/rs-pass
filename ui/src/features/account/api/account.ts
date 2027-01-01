import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type Backend, backend } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";

/** Public; the same in every vault of the account. */
export const useAccountKey = () =>
  useQuery({ queryKey: ["account", "key"], queryFn: () => backend.accountKey() });

export type RekeyReport = Omit<Awaited<ReturnType<Backend["accountRekey"]>>, "kit">;

export const usePrepareRekey = () =>
  useSecretAction((password: string) => backend.accountRekeyPrepare(password));

export const useRekey = () =>
  useSecretAction(
    async (password: string, saved: string, old: string | null): Promise<RekeyReport> => {
      const { switched, not_rekeyed, reopen_error } = await backend.accountRekey(
        password,
        saved,
        old,
      );
      return { switched, not_rekeyed, reopen_error };
    },
  );

/** Join again after another device rekeyed; refetches everything. */
export function useRejoin() {
  const client = useQueryClient();
  return useSecretAction(async (password: string, secretKey: string) => {
    const result = await backend.accountRejoin(password, secretKey);
    await client.invalidateQueries();
    return result;
  });
}

/** The Emergency Kit again, after the master password; never cached. */
export const useEmergencyKit = () =>
  useSecretAction((password: string) => backend.accountEmergencyKit(password));
