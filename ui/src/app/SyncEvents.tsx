import { useCallback } from "react";
import { useRekeyedStore } from "@/features/account/stores/rekeyed";
import { useSyncEvents } from "@/features/sync/hooks/useSyncEvents";
import type { BackendErrorCode } from "@/lib/backend";

export function SyncEvents() {
  const setRekeyed = useRekeyedStore((s) => s.setRekeyed);
  useSyncEvents(
    useCallback((error: BackendErrorCode) => error === "rekeyed" && setRekeyed(true), [setRekeyed]),
  );
  return null;
}
