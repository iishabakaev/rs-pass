import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { backend, type MemberRole } from "@/lib/backend";

const keys = {
  list: (vault: string) => ["sharing", "service", vault] as const,
  audit: (vault: string, since: string) => ["sharing", "audit", vault, since] as const,
  transport: (vault: string) => ["sharing", "transport", vault] as const,
};

/** Service accounts and the access log need the vault on a sync server. */
export const useOnServer = (vault: string) =>
  useQuery({
    queryKey: keys.transport(vault),
    queryFn: async () => Boolean((await backend.syncStatus(vault)).server),
  });

export const useServiceAccounts = (vault: string, enabled: boolean) =>
  useQuery({
    queryKey: keys.list(vault),
    queryFn: () => backend.serviceAccounts(vault),
    enabled,
  });

/** Membership changes: the account list and members both refetch. */
function useServiceMutation<V, R>(fn: (vars: V) => Promise<R>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: () => client.invalidateQueries({ queryKey: ["sharing"] }),
  });
}

interface CreateServiceAccount {
  name: string;
  role: MemberRole;
  also: string[];
  password: string;
}

/** Resolves to the token: shown once, never cached (mutation data only). */
export const useCreateServiceAccount = (vault: string) =>
  useServiceMutation((v: CreateServiceAccount) =>
    backend.serviceAccountCreate(vault, v.also, v.name, v.role, v.password),
  );

export const useAddServiceAccount = (vault: string) =>
  useServiceMutation((v: { token: string; name: string; role: MemberRole; password: string }) =>
    backend.serviceAccountAdd(vault, v.token, v.name, v.role, v.password),
  );

export const useRemoveServiceAccount = (vault: string) =>
  useServiceMutation((v: { userId: string; password: string }) =>
    backend.serviceAccountRemove(vault, v.userId, v.password),
  );

export const useAccessLog = (vault: string, since: string) =>
  useQuery({ queryKey: keys.audit(vault, since), queryFn: () => backend.vaultAudit(vault, since) });

export const useExportAccessLog = (vault: string) =>
  useMutation({ mutationFn: (since: string) => backend.vaultAuditExport(vault, since) });
