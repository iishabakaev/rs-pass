import { useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { browser } from "wxt/browser";
import { isDesktopEventMessage } from "@/lib/bridge/internal";
import type { Result } from "@/lib/bridge/protocol";
import { itemsKey, statusKey } from "../api/bridge-queries";

/** Cancel old requests before changing state, then reload metadata for the new desktop state. */
export function useDesktopEvents(): void {
  const qc = useQueryClient();
  useEffect(() => {
    const listener = (msg: unknown) => {
      if (!isDesktopEventMessage(msg)) return;
      void qc.cancelQueries({ queryKey: itemsKey });
      qc.removeQueries({ queryKey: itemsKey });
      void qc.cancelQueries({ queryKey: statusKey });
      qc.setQueryData<Result<"status">>(statusKey, (status) =>
        status
          ? {
              ...status,
              paired: msg.event === "not_paired" ? false : status.paired,
              unlocked: msg.event === "unlocked",
            }
          : status,
      );
      void qc.invalidateQueries({ queryKey: statusKey });
    };
    browser.runtime.onMessage.addListener(listener);
    return () => browser.runtime.onMessage.removeListener(listener);
  }, [qc]);
}
