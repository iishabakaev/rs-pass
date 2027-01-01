import { useEffect, useRef } from "react";
import { backend } from "@/lib/backend";

/** Runs `onShown` each time the global shortcut or the tray shows the Quick Access window. */
export function useQuickShown(onShown: () => void): void {
  const latest = useRef(onShown);
  latest.current = onShown;
  useEffect(() => {
    let stop: (() => void) | undefined;
    let active = true;
    void backend
      .onQuickShown(() => latest.current())
      .then((unlisten) => {
        if (active) stop = unlisten;
        else unlisten();
      });
    return () => {
      active = false;
      stop?.();
    };
  }, []);
}
