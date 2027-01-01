import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { backend, type MemberRole } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";
import { vaultKeys } from "@/lib/vaults";

const keys = { members: (vault: string) => ["sharing", "members", vault] as const };

export const useVaultMembers = (vault: string) =>
  useQuery({ queryKey: keys.members(vault), queryFn: () => backend.vaultMembers(vault) });

export function useRefreshMembers(vault: string) {
  const client = useQueryClient();
  return () =>
    Promise.all([
      client.invalidateQueries({ queryKey: keys.members(vault) }),
      client.invalidateQueries({ queryKey: vaultKeys.list }),
    ]);
}

export const useSharingTransport = (vault: string) =>
  useQuery({
    queryKey: ["sync", "status", vault],
    queryFn: () => backend.syncStatus(vault),
  });

export const useDirectorySupport = (vault: string, server: string | null) =>
  useQuery({
    queryKey: ["sharing", "account-directory", vault, server],
    queryFn: () => backend.vaultDirectorySupported(vault),
    enabled: server !== null,
    retry: false,
  });

/** Membership changes also change the vault list (`shared`, `role`). */
function useMembersMutation<V>(vault: string, fn: (vars: V) => Promise<unknown>) {
  const refresh = useRefreshMembers(vault);
  return useMutation({ mutationFn: fn, onSuccess: refresh });
}

export const useMemberKeyCheck = () =>
  useMutation({ mutationFn: (key: string) => backend.memberKeyCheck(key) });

/** Membership changes take the master password again (checked in the backend). */
export const useShareVault = (vault: string) =>
  useMembersMutation(vault, (v: { key: string; role: MemberRole; password: string }) =>
    backend.vaultShare(vault, v.key, v.role, v.password),
  );

export const useSetMemberRole = (vault: string) =>
  useMembersMutation(vault, (v: { userId: string; role: MemberRole; password: string }) =>
    backend.vaultSetRole(vault, v.userId, v.role, v.password),
  );

export const useRemoveMember = (vault: string) =>
  useMembersMutation(vault, (v: { userId: string; password: string }) =>
    backend.vaultRemoveMember(vault, v.userId, v.password),
  );

/** New vault with the same items and members; refetch everything (items, vaults, sync). */
export function useRecreateVault(vault: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (password: string) => backend.vaultRecreate(vault, password),
    onSuccess: () => client.invalidateQueries(),
  });
}

export const useLeaveVault = (vault: string) =>
  useMembersMutation(vault, () => backend.vaultLeave(vault));

/** A cancelled folder picker returns null. */
export function useJoinSharedFolder() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (from: "folder" | "icloud") =>
      from === "folder" ? backend.vaultJoinSharedFolder() : backend.vaultJoinSharedIcloud(),
    onSettled: () => client.invalidateQueries(),
  });
}

/** The server path can be private. Even a partial join can change vaults, items and sync state. */
export function useJoinSharedServer() {
  const client = useQueryClient();
  return useSecretAction(async (server: string, vaultIds: string[]) => {
    try {
      return await backend.vaultJoinSharedServer(server, vaultIds);
    } finally {
      await client.invalidateQueries();
    }
  });
}
