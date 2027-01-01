import { type KeyboardEvent, type RefObject, useEffect } from "react";
import { primaryKey } from "@/lib/shortcuts";

const ROW = "[data-item-link]";

/** Arrow/Home/End move focus between rows inside the list container. */
export function onListKeyDown(event: KeyboardEvent<HTMLElement>): void {
  const rows = [...event.currentTarget.querySelectorAll<HTMLElement>(ROW)];
  const current = rows.indexOf(document.activeElement as HTMLElement);
  const next = {
    ArrowDown: Math.min(current + 1, rows.length - 1),
    ArrowUp: Math.max(current - 1, 0),
    Home: 0,
    End: rows.length - 1,
  }[event.key];
  if (next === undefined || rows.length === 0) return;
  event.preventDefault();
  rows[next]?.focus();
}

/** `/` focuses the search box unless typing in a field or working in a form; Cmd/Ctrl+F from
 * anywhere. */
export function useSlashFocus(ref: RefObject<HTMLInputElement | null>): void {
  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.code === "KeyF" && primaryKey(e) && !e.shiftKey) {
        e.preventDefault();
        ref.current?.focus();
        return;
      }
      const target = e.target as HTMLElement;
      if (e.key !== "/" || target.closest("input, textarea, [contenteditable], form")) return;
      e.preventDefault();
      ref.current?.focus();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [ref]);
}
