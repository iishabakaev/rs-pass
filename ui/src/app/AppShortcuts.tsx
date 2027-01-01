import { useNavigate, useRouterState } from "@tanstack/react-router";
import { useEffect, useEffectEvent } from "react";
import { useNewItemMenu } from "@/features/items/stores/new-item-menu";
import { canImportFiles, usePlatform } from "@/lib/platform";
import { primaryKey } from "@/lib/shortcuts";
import { railTargets } from "./nav-targets";

/** Cmd/Ctrl+1… rail screens, +Comma Settings, +N the New item menu (`desktop.md` § Keyboard).
 * Cmd/Ctrl+F lives with the search box, Shift+L with auto-lock, Shift+S with Sync now. */
export function AppShortcuts() {
  const navigate = useNavigate();
  const transfer = canImportFiles(usePlatform());
  const onItemList = useRouterState({
    select: (s) =>
      s.location.pathname.startsWith("/items") &&
      (s.location.search as { view?: string }).view !== "trash",
  });
  const openNewItem = useNewItemMenu((s) => s.setOpen);

  const onKey = useEffectEvent((e: KeyboardEvent) => {
    if (!primaryKey(e) || e.shiftKey) return;
    const digit = /^Digit([1-9])$/.exec(e.code)?.[1];
    const target = digit ? railTargets(transfer)[Number(digit) - 1] : undefined;
    if (target) void navigate({ to: target });
    else if (e.code === "Comma") void navigate({ to: "/settings" });
    else if (e.code === "KeyN") {
      // Trash and other screens have no New item menu: go to All items first.
      if (onItemList) openNewItem(true);
      else void navigate({ to: "/items" }).then(() => openNewItem(true));
    } else return;
    e.preventDefault();
  });

  useEffect(() => {
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  return null;
}
