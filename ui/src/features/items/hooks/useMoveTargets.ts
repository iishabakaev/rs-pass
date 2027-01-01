import type { ItemDetail, VaultSummary } from "@/lib/backend";
import { useCanWrite, useHasVaults, useVaultList, writable } from "@/lib/vaults";

/** Vaults the item can move to: none with a single vault or without write access to its own. */
export function useMoveTargets(item: ItemDetail): VaultSummary[] {
  const others = useVaultList().filter((v) => v.id !== item.vault_id && writable(v));
  const many = useHasVaults();
  const canWrite = useCanWrite(item.vault_id);
  return many && canWrite ? others : [];
}
