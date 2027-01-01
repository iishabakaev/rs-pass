import { type KeyboardEvent, useState } from "react";
import type { CopyField, Suggestion } from "@/lib/bridge/protocol";

/** Copy shortcut as in the app's item list: Ctrl/Cmd+C username, +Shift password, +Alt code.
 * `code` is the physical key: Alt+C types another character on macOS. */
function copyShortcut(e: KeyboardEvent): CopyField | null {
  if (e.code !== "KeyC" || !(e.metaKey || e.ctrlKey) || (e.shiftKey && e.altKey)) return null;
  if (e.shiftKey) return "password";
  return e.altKey ? "totp" : "username";
}

/**
 * Search box keys over the results (combobox pattern): ↑/↓ move the highlight, Enter fills the
 * highlighted login, copy shortcuts act on it. The highlight starts on the first login that
 * matches the page.
 */
export function useResultNavigation(
  list: Suggestion[],
  onFill: (id: string) => void,
  onCopy: (id: string, field: CopyField) => void,
  onNavigate: (id: string) => void,
) {
  const [activeId, setActiveId] = useState<string | null>(null);
  const picked =
    list.find((i) => i.id === activeId) ?? list.find((i) => i.match !== null) ?? list[0];

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (!picked || e.nativeEvent.isComposing) return;
    const unmodified = !(e.altKey || e.ctrlKey || e.metaKey || e.shiftKey);
    if (unmodified && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
      e.preventDefault();
      const at = list.indexOf(picked);
      const next =
        list[Math.max(0, Math.min(list.length - 1, at + (e.key === "ArrowDown" ? 1 : -1)))];
      if (next) {
        setActiveId(next.id);
        onNavigate(next.id);
      }
      return;
    }
    if (unmodified && e.key === "Enter" && picked.kind === "login" && picked.match !== null) {
      e.preventDefault();
      onFill(picked.id);
      return;
    }
    const field = copyShortcut(e);
    const input = e.currentTarget;
    if (field && input.selectionStart === input.selectionEnd) {
      e.preventDefault();
      onCopy(picked.id, field);
    }
  };

  return { picked, setActiveId, onKeyDown };
}
