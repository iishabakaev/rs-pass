import { describe, expect, it } from "vitest";
import type { ItemSummary } from "@/lib/backend";
import { RECENT_COUNT, recentItems, sortItems } from "./sort";

const item = (title: string, at: Partial<ItemSummary> = {}): ItemSummary => ({
  id: title,
  vault_id: "v",
  kind: "login",
  title,
  subtitle: null,
  has_url: false,
  tags: [],
  favorite: false,
  trashed: false,
  created: null,
  modified: null,
  last_used: null,
  ...at,
});

describe("item sort", () => {
  const a = item("A", {
    created: Date.parse("2026-01-03"),
    modified: Date.parse("2026-01-04"),
    last_used: null,
  });
  const b = item("B", {
    created: Date.parse("2026-01-01"),
    modified: Date.parse("2026-01-05"),
    last_used: Date.parse("2026-02-01"),
  });
  const c = item("C", {
    created: Date.parse("2026-01-02"),
    modified: Date.parse("2026-01-01"),
    last_used: Date.parse("2026-03-01"),
  });
  const byTitle = [a, b, c];
  const titles = (items: ItemSummary[]) => items.map((i) => i.title);

  it("keeps Rust's title order and sorts the others newest first", () => {
    expect(titles(sortItems(byTitle, "title"))).toEqual(["A", "B", "C"]);
    expect(titles(sortItems(byTitle, "created"))).toEqual(["A", "C", "B"]);
    expect(titles(sortItems(byTitle, "modified"))).toEqual(["B", "A", "C"]);
    expect(titles(sortItems(byTitle, "recent"))).toEqual(["C", "B", "A"]);
  });

  it("lists only used items, newest first, at most RECENT_COUNT", () => {
    expect(titles(recentItems(byTitle))).toEqual(["C", "B"]);
    const many = Array.from({ length: 8 }, (_, i) =>
      item(`I${i}`, { last_used: Date.parse(`2026-01-0${i + 1}`) }),
    );
    expect(recentItems(many)).toHaveLength(RECENT_COUNT);
  });
});
