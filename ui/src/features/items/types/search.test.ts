import { describe, expect, it } from "vitest";
import type { ItemSummary } from "@/lib/backend";
import { matchesSearch, searchToFilter } from "./search";

const item = (over: Partial<ItemSummary>): ItemSummary => ({
  id: "i",
  vault_id: "v1",
  kind: "login",
  title: "T",
  subtitle: null,
  has_url: false,
  tags: [],
  favorite: false,
  trashed: false,
  created: null,
  modified: null,
  last_used: null,
  ...over,
});

describe("items search", () => {
  it("searches one trash/active scope, whatever the other filters", () => {
    expect(searchToFilter({})).toEqual({});
    expect(searchToFilter({ view: "favorites", kind: "card", tag: "a", vault: "v1" })).toEqual({});
    expect(searchToFilter({ view: "trash", vault: "v1" })).toEqual({ trashed: true });
  });

  it("applies trash, favorites, kind, tag and vault on the shared list", () => {
    const fav = item({ favorite: true, tags: ["a"] });
    expect(matchesSearch(fav, { view: "favorites", kind: "login", tag: "a", vault: "v1" })).toBe(
      true,
    );
    expect(matchesSearch(item({}), { view: "favorites" })).toBe(false);
    expect(matchesSearch(fav, { kind: "card" })).toBe(false);
    expect(matchesSearch(fav, { tag: "b" })).toBe(false);
    expect(matchesSearch(fav, { vault: "v2" })).toBe(false);
    expect(matchesSearch(item({ trashed: true }), {})).toBe(false);
    expect(matchesSearch(item({ trashed: true }), { view: "trash" })).toBe(true);
    expect(matchesSearch(item({}), { view: "trash" })).toBe(false);
  });

  it("lists only logins holding a passkey in Passkeys, never trashed ones", () => {
    expect(matchesSearch(item({ has_passkey: true }), { view: "passkeys" })).toBe(true);
    expect(matchesSearch(item({}), { view: "passkeys" })).toBe(false);
    expect(matchesSearch(item({ has_passkey: true, trashed: true }), { view: "passkeys" })).toBe(
      false,
    );
    expect(matchesSearch(item({ has_passkey: true }), { view: "passkeys", vault: "v2" })).toBe(
      false,
    );
  });
});
