import { useEffect, useEffectEvent } from "react";
import { primaryKey } from "@/lib/shortcuts";

/** Text fields keep Ctrl/Cmd+Backspace (delete a word or the line). */
const editable = (target: EventTarget | null) =>
  target instanceof HTMLElement &&
  (target.isContentEditable || /^(?:INPUT|TEXTAREA|SELECT)$/.test(target.tagName));

/** Ctrl/Cmd+Backspace on the open item: move it to trash (`desktop.md` § Keyboard). */
export function useTrashShortcut(onTrash: () => void, enabled: boolean): void {
  const onKey = useEffectEvent((e: KeyboardEvent) => {
    if (!enabled || e.code !== "Backspace" || !primaryKey(e) || e.shiftKey) return;
    // Not while a dialog or menu is open over the item.
    if (
      editable(e.target) ||
      document.querySelector("[role=dialog],[role=alertdialog],[role=menu]")
    )
      return;
    e.preventDefault();
    onTrash();
  });
  useEffect(() => {
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
}
