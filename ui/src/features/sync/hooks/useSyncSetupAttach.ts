import { useState } from "react";
import type { SyncTransport, SyncVaultError } from "@/lib/backend";
import { useSyncAttach } from "../api/sync";

/** Attach the selected vaults to one transport; `failed`: vaults that did not attach. */
export function useSyncSetupAttach(selected: string[], onAttached: (ids: string[]) => void) {
  const attach = useSyncAttach();
  const [failed, setFailed] = useState<SyncVaultError[]>([]);
  const run = async (transport: SyncTransport) => {
    setFailed([]);
    const outcome = await attach.run(selected, transport);
    if (!outcome.ok) throw outcome.error;
    const result = outcome.value;
    if (!result) return;
    setFailed(result.failed);
    onAttached(result.attached);
  };
  const quiet = (transport: SyncTransport) => run(transport).catch(() => {});

  return { attach: { error: attach.error, isPending: attach.pending }, failed, run, quiet };
}
