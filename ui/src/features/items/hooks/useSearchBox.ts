import { useNavigate } from "@tanstack/react-router";
import { type KeyboardEvent, useRef } from "react";
import type { ItemsSearch } from "../types/search";
import { useSlashFocus } from "./useListKeyboard";

/** The list search box: query in the URL, `/` focuses, Esc clears, ArrowDown enters the list. */
export function useSearchBox(search: ItemsSearch) {
  const navigate = useNavigate();
  const searchRef = useRef<HTMLInputElement>(null);
  useSlashFocus(searchRef);
  const setQuery = (q: string) =>
    // Stay on the current child route: leaving `/items/new` would drop the draft.
    navigate({
      to: ".",
      search: (prev: ItemsSearch) => ({ ...prev, q: q || undefined }),
      replace: true,
      // The list scrolls itself back to the top for a new query.
      resetScroll: false,
    });
  const clear = () => {
    void setQuery("");
    searchRef.current?.focus();
  };
  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.defaultPrevented || e.nativeEvent.isComposing) return;
    // Only with a query: an empty box lets Esc reach the list (end selection) or a drawer.
    if (e.key === "Escape" && search.q) {
      e.preventDefault();
      e.stopPropagation();
      clear();
    }
    if (e.key === "ArrowDown")
      e.currentTarget.closest("section")?.querySelector<HTMLElement>("[data-item-link]")?.focus();
  };
  return { searchRef, setQuery, clear, onKeyDown };
}
