import { useEffect, useEffectEvent } from "react";
import { toastError } from "@/lib/backend-errors";
import { useAnySyncAttached, useSyncAll } from "../api/sync";
import { useSyncAllReport } from "./useSyncAllReport";

/** Header "Sync now": every attached vault, result (failed vaults by name) as a toast, Ctrl/Cmd+Shift+S. */
export function useSyncAllAction() {
  const sync = useSyncAll();
  const attached = useAnySyncAttached().data === true;
  const report = useSyncAllReport();
  const run = () => {
    if (attached && !sync.isPending)
      sync.mutate(undefined, { onSuccess: report, onError: toastError });
  };

  const onKey = useEffectEvent((e: KeyboardEvent) => {
    if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === "s") {
      e.preventDefault();
      run();
    }
  });
  useEffect(() => {
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return { run, pending: sync.isPending, attached };
}
