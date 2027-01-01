import { useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { backend } from "@/lib/backend";
import { setLastUsed } from "@/lib/last-used";

/** Copies in Quick Access move items into "Recently used" here without listing them again. */
export function QuickHiddenEvents() {
  const client = useQueryClient();
  useEffect(() => {
    let stop: (() => void) | undefined;
    let active = true;
    void backend
      .onQuickHidden((used) => setLastUsed(client, used))
      .then((unlisten) => {
        if (active) stop = unlisten;
        else unlisten();
      });
    return () => {
      active = false;
      stop?.();
    };
  }, [client]);
  return null;
}
