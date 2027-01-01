import { useVirtualizer, type Virtualizer } from "@tanstack/react-virtual";
import {
  type KeyboardEvent,
  type RefObject,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import type { ItemSummary } from "@/lib/backend";
import { useWideLayout } from "@/lib/wide-layout";
import { useListPrefs } from "../stores/list-prefs";

/** Row height guesses before measuring, with the 2 px gap: 50 or 54 px (without and with a
 * subtitle); compact rows are 32 px plus the gap, from `md` only (phones keep 44 pt rows). */
const ROW_PX = 50;
const COMPACT_ROW_PX = 34;

/**
 * Only the rows on screen (plus a few) are mounted. The list sits in `scrollRef` below
 * `headRef` (setup checklist, "Recently used"), whose height is tracked. Arrow keys, Home and
 * End move focus through all rows, scrolling off-screen ones in first. A new `query` scrolls
 * back to the top, where the best matches are.
 */
export function useItemVirtualizer(
  scrollRef: RefObject<HTMLElement | null>,
  items: ItemSummary[],
  query: string | undefined,
) {
  const wide = useWideLayout();
  const compact = useListPrefs((s) => s.density === "compact") && wide;
  const listRef = useRef<HTMLUListElement>(null);
  const headRef = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: items.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => (compact ? COMPACT_ROW_PX : ROW_PX),
    getItemKey: (index) => items[index]?.id ?? index,
    overscan: 6,
    useAnimationFrameWithResizeObserver: true,
    scrollMargin: useListOffset(listRef, headRef),
  });
  const shownQuery = useRef(query);
  useEffect(() => {
    // Not on mount: coming back to the list keeps its scroll position (router restoration).
    if (shownQuery.current === query) return;
    shownQuery.current = query;
    virtualizer.scrollToOffset(0);
  }, [virtualizer, query]);
  const onKeyDown = useRowFocus(listRef, virtualizer, items.length);
  return { virtualizer, listRef, headRef, onKeyDown };
}

/** Distance from the top of the scroll area to the list, kept while the head resizes. */
function useListOffset(
  listRef: RefObject<HTMLElement | null>,
  headRef: RefObject<HTMLElement | null>,
): number {
  const [offset, setOffset] = useState(0);
  useLayoutEffect(() => {
    const update = () => setOffset(listRef.current?.offsetTop ?? 0);
    update();
    if (!headRef.current || typeof ResizeObserver === "undefined") return;
    let frame = 0;
    // Next frame: a layout change inside the observer callback would loop.
    const observer = new ResizeObserver(() => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(update);
    });
    observer.observe(headRef.current);
    return () => {
      cancelAnimationFrame(frame);
      observer.disconnect();
    };
  }, [listRef, headRef]);
  return offset;
}

const ROW_LINK = "[data-item-link]";

function useRowFocus(
  listRef: RefObject<HTMLElement | null>,
  virtualizer: Virtualizer<HTMLElement, Element>,
  count: number,
) {
  const pending = useRef<number | null>(null);
  const focus = (index: number) => {
    const row = listRef.current?.querySelector<HTMLElement>(`[data-index="${index}"] ${ROW_LINK}`);
    pending.current = row ? null : index;
    row?.focus();
  };
  // The target row mounts after the scroll re-renders the list.
  useEffect(() => {
    if (pending.current !== null) focus(pending.current);
  });
  return (e: KeyboardEvent<HTMLElement>) => {
    const li = (e.target as HTMLElement).closest<HTMLElement>("li[data-index]");
    // A key pressed before the previous target mounted moves on from that target.
    const current = pending.current ?? (li ? Number(li.dataset.index) : -1);
    const next = {
      ArrowDown: Math.min(current + 1, count - 1),
      ArrowUp: Math.max(current - 1, 0),
      Home: 0,
      End: count - 1,
    }[e.key];
    if (next === undefined || count === 0) return;
    e.preventDefault();
    virtualizer.scrollToIndex(next);
    focus(next);
  };
}
