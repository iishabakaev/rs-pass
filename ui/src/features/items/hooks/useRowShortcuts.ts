import type { KeyboardEvent } from "react";
import type { ItemSummary } from "@/lib/backend";
import type { QuickCopyField } from "./useQuickCopy";

/**
 * Shortcut for a focused row, as 1Password: Ctrl/Cmd+C username, +Shift password, +Alt
 * one-time code. `code` is the physical key: Alt+C types another character on macOS.
 */
export function rowShortcut(e: KeyboardEvent): QuickCopyField | null {
  if (e.code !== "KeyC" || !(e.metaKey || e.ctrlKey)) return null;
  if (e.shiftKey && e.altKey) return null;
  if (e.shiftKey) return "password";
  if (e.altKey) return "code";
  return "username";
}

/** List keydown: copies from the focused row unless text is selected (plain copy then). */
export function onRowShortcut(
  e: KeyboardEvent<HTMLElement>,
  items: ItemSummary[],
  copy: (item: ItemSummary, field: QuickCopyField) => void,
): void {
  const field = rowShortcut(e);
  const row = (e.target as HTMLElement).closest<HTMLElement>("[data-item-link]");
  if (!field || !row || window.getSelection()?.toString()) return;
  const item = items.find((i) => i.id === row.dataset.itemId);
  if (!item) return;
  e.preventDefault();
  copy(item, field);
}
