/** Drops ids that left the list; the same set when none did. */
export function keepListed(prev: ReadonlySet<string>, order: string[]): ReadonlySet<string> {
  const visible = new Set(order);
  const kept = [...prev].filter((id) => visible.has(id));
  return kept.length === prev.size ? prev : new Set(kept);
}

export function toggled(prev: ReadonlySet<string>, id: string): ReadonlySet<string> {
  const next = new Set(prev);
  if (!next.delete(id)) next.add(id);
  return next;
}

/** Rows from `anchor` (or `id` alone without one) to `id`, in list order. */
export function rangeIds(order: string[], anchor: string | null, id: string): string[] {
  const from = order.indexOf(anchor ?? id);
  const to = order.indexOf(id);
  const [start, end] = from < to ? [from, to] : [to, from];
  return order.slice(Math.max(start, 0), end + 1);
}

/** What a row click does: extend the range, toggle the row, or open the item. */
export function clickIntent(
  e: { shiftKey: boolean; metaKey: boolean; ctrlKey: boolean },
  active: boolean,
  anchor: string | null,
): "range" | "toggle" | "open" {
  if (e.shiftKey && (active || anchor)) return "range";
  if (e.metaKey || e.ctrlKey || active) return "toggle";
  return "open";
}
