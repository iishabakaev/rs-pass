import type { KeyboardEvent, ReactNode } from "react";
import type { ItemSummary } from "@/lib/backend";
import type { useItemVirtualizer } from "../hooks/useItemVirtualizer";

interface VirtualRowsProps {
  rows: ReturnType<typeof useItemVirtualizer>;
  items: ItemSummary[];
  label: string;
  renderRow: (item: ItemSummary) => ReactNode;
  onKeyDown: (e: KeyboardEvent<HTMLElement>) => void;
}

/** The item list with only the rows on screen mounted; its height is the full list's. */
export function VirtualRows({ rows, items, label, renderRow, onKeyDown }: VirtualRowsProps) {
  const { virtualizer } = rows;
  const offset = virtualizer.options.scrollMargin;
  return (
    <ul
      ref={rows.listRef}
      aria-label={label}
      className="relative"
      style={{ height: virtualizer.getTotalSize() }}
      onKeyDown={(e) => {
        onKeyDown(e);
        rows.onKeyDown(e);
      }}
    >
      {virtualizer.getVirtualItems().map((row) => {
        const item = items[row.index];
        return (
          item && (
            <li
              key={row.key}
              data-index={row.index}
              ref={virtualizer.measureElement}
              aria-setsize={items.length}
              aria-posinset={row.index + 1}
              className="absolute inset-x-0 top-0 pb-0.5"
              style={{ transform: `translateY(${row.start - offset}px)` }}
            >
              {renderRow(item)}
            </li>
          )
        );
      })}
    </ul>
  );
}
