import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { backend } from "@/lib/backend";

/** Subscribe before requesting the initial state: the shortcut can run during page load. */
export function useQuickPresentation(): boolean {
  const client = useQueryClient();
  const [visible, setVisible] = useState(false);
  useEffect(() => {
    let active = true;
    let events = 0;
    let listening = false;
    const stop: (() => void)[] = [];
    const apply = (shown: boolean) => {
      if (!active) return;
      if (shown) client.removeQueries({ type: "inactive" });
      setVisible(shown);
    };
    async function connect() {
      for (const [subscribe, shown] of [
        [backend.onQuickShown, true],
        [backend.onQuickHidden, false],
      ] as const) {
        const unlisten = await subscribe(() => {
          events++;
          if (listening) apply(shown);
        });
        if (!active) {
          unlisten();
          return;
        }
        stop.push(unlisten);
      }
      listening = true;
      const before = events;
      const presented = await backend.quickIsPresented();
      if (events === before) apply(presented);
    }
    void connect().catch(() => apply(false));
    return () => {
      active = false;
      for (const unlisten of stop) unlisten();
    };
  }, [client]);
  return visible;
}
