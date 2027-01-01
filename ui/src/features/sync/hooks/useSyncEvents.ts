import { useLingui } from "@lingui/react/macro";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { toast } from "sonner";
import { BackendError, type BackendErrorCode, backend } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";

/** What pulled or saved items can change. Not settings, generator history or site icons
 * (an `item-icon` refetch would ask the desktop for every icon on screen again). */
const CHANGED = [["items"], ["vaults"], ["sync"], ["health"], ["sharing"]];

/**
 * Background sync rounds and extension saves: refetch item views when items changed, else only
 * sync status; failures as a non-blocking toast and `onError`.
 */
export function useSyncEvents(onError?: (error: BackendErrorCode) => void): void {
  const client = useQueryClient();
  const { t } = useLingui();
  useEffect(() => {
    let stop: (() => void) | undefined;
    let active = true;
    void backend
      .onSyncUpdated((error, changed, warning) => {
        for (const queryKey of changed ? CHANGED : [["sync"]]) {
          void client.invalidateQueries({ queryKey });
        }
        if (warning) {
          toast.warning(t`Some device logs could not sync.`, {
            description: warning.diagnostic ?? undefined,
          });
        }
        if (!error) return;
        toastError(new BackendError(error.code, error.diagnostic));
        onError?.(error.code);
      })
      .then((unlisten) => {
        if (active) stop = unlisten;
        else unlisten();
      });
    return () => {
      active = false;
      stop?.();
    };
  }, [client, onError, t]);
}
