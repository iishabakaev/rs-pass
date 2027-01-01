import { useState } from "react";
import type { SyncStatus, VaultSummary } from "@/lib/backend";
import { useVaultList } from "@/lib/vaults";
import { useSyncStatuses } from "../api/sync";

export const isAttached = (s: SyncStatus) => Boolean(s.folder || s.server || s.p2p);

export interface VaultSyncRowData {
  vault: VaultSummary;
  /** `undefined` while loading or after an error. */
  status?: SyncStatus;
  error: unknown;
}

/**
 * Settings → Sync: every vault with its status, the vaults setup applies to (default: every
 * vault that syncs nowhere) and the open detail panels.
 */
export function useSyncVaults() {
  const vaults = useVaultList();
  const queries = useSyncStatuses(vaults.map((v) => v.id));
  const rows: VaultSyncRowData[] = vaults.map((vault, i) => ({
    vault,
    status: queries[i]?.data,
    error: queries[i]?.error,
  }));
  const unattached = rows.filter((r) => r.status && !isAttached(r.status)).map((r) => r.vault);
  const [picked, setPicked] = useState<string[] | null>(null);
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const selected = (picked ?? unattached.map((v) => v.id)).filter((id) =>
    unattached.some((v) => v.id === id),
  );

  const toggle = (id: string) =>
    setOpen((prev) => {
      const next = new Set(prev);
      if (!next.delete(id)) next.add(id);
      return next;
    });
  /** After setup: show the new panels, select the remaining vaults again. */
  const attached = (ids: string[]) => {
    setOpen((prev) => new Set([...prev, ...ids]));
    setPicked(null);
  };

  return { rows, unattached, selected, select: setPicked, open, toggle, attached };
}
