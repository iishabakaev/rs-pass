import type { KeyboardEvent } from "react";
import type { ItemSummary } from "@/lib/backend";
import { useQuickCopy } from "./useQuickCopy";
import { onRowShortcut } from "./useRowShortcuts";
import type { Selection } from "./useSelection";

/** List keydown: Esc ends the selection, row shortcuts copy from the focused row. */
export function useItemListKeys(items: ItemSummary[], selection: Selection) {
  const copy = useQuickCopy();
  return (e: KeyboardEvent<HTMLElement>) => {
    if (e.key === "Escape" && selection.active) selection.clear();
    onRowShortcut(e, items, copy);
  };
}
