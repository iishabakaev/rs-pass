import { describe, expect, it } from "vitest";
import { memoryArea, preferRecent, RECENT_ITEM_MS, RecentItems } from "./recent-items";

describe("RecentItems", () => {
  it("remembers the item per tab for two minutes", async () => {
    let now = 1_000;
    const recent = new RecentItems(memoryArea(), () => now);
    await recent.remember(1, "a");
    expect(await recent.get(1)).toBe("a");
    expect(await recent.get(2)).toBeNull();
    now += RECENT_ITEM_MS + 1;
    expect(await recent.get(1)).toBeNull();
  });
});

describe("preferRecent", () => {
  it("moves the remembered item first and leaves others in order", () => {
    const items = [{ id: "a" }, { id: "b" }, { id: "c" }];
    expect(preferRecent(items, "c").map((i) => i.id)).toEqual(["c", "a", "b"]);
    expect(preferRecent(items, "x")).toBe(items);
    expect(preferRecent(items, null)).toBe(items);
  });
});
