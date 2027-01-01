import { useLingui } from "@lingui/react/macro";
import type { SyncSummary } from "@/lib/bridge/protocol";
import { useSync } from "../api/bridge-queries";
import { errorCode, errorText } from "../error-text";

/** "Sync now" in the popup: the desktop does the work; the outcome is one line of text. */
export function useSyncAction(setNotice: (message: string | null) => void) {
  const { t } = useLingui();
  const sync = useSync();

  const describe = ({
    attached,
    pulled,
    pushed,
    conflicts,
    failed,
    transport_errors: methods = 0,
    device_errors: devices = 0,
  }: SyncSummary) => {
    if (attached === 0 && !failed && !methods && !devices)
      return t`No vault syncs yet. Set it up in rs-pass, Settings → Sync.`;
    const done =
      failed || methods || devices
        ? t`Sync incomplete. Received ${pulled}, sent ${pushed}. Failed vaults ${failed}, methods ${methods}, device logs ${devices}. Details in rs-pass.`
        : t`Synced. Received ${pulled}, sent ${pushed}.`;
    return conflicts > 0 ? `${done} ${t`Edited on two devices at once: ${conflicts}.`}` : done;
  };
  const run = () => {
    setNotice(null);
    sync.mutate(undefined, {
      onSuccess: (summary) => setNotice(describe(summary)),
      onError: (err) => setNotice(errorText(errorCode(err), "sync")),
    });
  };
  return { run, pending: sync.isPending };
}
