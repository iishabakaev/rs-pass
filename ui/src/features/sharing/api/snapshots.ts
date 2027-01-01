import { useQuery, useQueryClient } from "@tanstack/react-query";
import { backend, type SnapshotAction, type SnapshotIssue } from "@/lib/backend";

const sharesKey = (vault: string) => ["sharing", "snapshots", vault] as const;
export const useSnapshotList = (vault: string) =>
  useQuery({
    queryKey: sharesKey(vault),
    queryFn: () => backend.snapshotList(vault),
    refetchInterval: 15_000,
    retry: false,
  });

export const useSnapshotItems = (vault: string, enabled: boolean) =>
  useQuery({
    queryKey: ["sharing", "snapshot-items", vault],
    enabled,
    queryFn: () => backend.itemList({ vault }),
  });

/** Secret inputs stay in the submit handler and go directly to IPC. */
export function useSnapshotActions(vault: string) {
  const client = useQueryClient();
  const refresh = () => client.invalidateQueries({ queryKey: sharesKey(vault) });
  return {
    async issue(options: SnapshotIssue, passphrase: string | null, password: string) {
      const id = await backend.snapshotIssue(vault, options, passphrase, password);
      void refresh();
      return id;
    },
    async revoke(id: string) {
      await backend.snapshotRevoke(vault, id);
      void refresh();
    },
    async receive(action: SnapshotAction, link: string, passphrase: string | null) {
      const receipt = await backend.snapshotReceive(vault, action, link, passphrase);
      if (receipt.kind === "saved") void client.invalidateQueries();
      return receipt;
    },
  };
}
