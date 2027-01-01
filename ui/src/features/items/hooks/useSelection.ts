import {
  type Dispatch,
  type MouseEvent,
  type RefObject,
  type SetStateAction,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { clickIntent, keepListed, rangeIds, toggled } from "../types/selection";

/**
 * Multi-select over the listed rows (`order`, on screen or not). Desktop: Cmd/Ctrl-click
 * toggles one row, Shift-click selects the range from the last clicked row. "Select" mode
 * (phones): a tap toggles. Selection drops rows that left the list (filter, search, sync).
 * `toggle` and `onRowClick` keep their identity, so memoized rows skip re-rendering.
 */
export function useSelection(order: string[]) {
  const [mode, setMode] = useState(false);
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const anchor = useRef<string | null>(null);
  const active = mode || selected.size > 0;
  const latest = useRef({ order, active });
  useLayoutEffect(() => {
    latest.current = { order, active };
  });

  useEffect(() => {
    setSelected((prev) => keepListed(prev, order));
  }, [order]);

  const toggle = useCallback((id: string) => {
    anchor.current = id;
    setSelected((prev) => toggled(prev, id));
  }, []);

  const clear = useCallback(() => {
    setSelected(new Set());
    setMode(false);
    anchor.current = null;
  }, []);

  const onRowClick = useRowClick(latest, anchor, toggle, setSelected);

  return useMemo(
    () => ({
      /** Checkboxes shown. */
      active,
      selected,
      setMode,
      toggle,
      clear,
      selectAll: () => setSelected(new Set(order)),
      onRowClick,
    }),
    [active, selected, toggle, clear, order, onRowClick],
  );
}

/** Row click: `true` when it changed the selection instead of opening the item. */
function useRowClick(
  latest: RefObject<{ order: string[]; active: boolean }>,
  anchor: RefObject<string | null>,
  toggle: (id: string) => void,
  setSelected: Dispatch<SetStateAction<ReadonlySet<string>>>,
) {
  return useCallback(
    (id: string, e: MouseEvent) => {
      const intent = clickIntent(e, latest.current.active, anchor.current);
      if (intent === "range") {
        const ids = rangeIds(latest.current.order, anchor.current, id);
        setSelected((prev) => new Set([...prev, ...ids]));
      } else if (intent === "toggle") toggle(id);
      else {
        anchor.current = id;
        return false;
      }
      e.preventDefault();
      return true;
    },
    [latest, anchor, toggle, setSelected],
  );
}

export type Selection = ReturnType<typeof useSelection>;
