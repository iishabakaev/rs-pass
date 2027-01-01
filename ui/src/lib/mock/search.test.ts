import { describe, expect, it } from "vitest";
import { searchItems } from "./search";
import type { StoredItem } from "./state";

const item = (id: string, title: string, fields: StoredItem["fields"] = {}, tags: string[] = []) =>
  ({
    id,
    vault: "v",
    title,
    fields,
    tags,
    trashed_at: null,
    favorite: false,
    kind: "login",
  }) as StoredItem;

const items = [
  item("gh", "GitHub", { urls: ["https://github.com"], username: "octo" }),
  item("mail", "Example Mail", { urls: ["https://mail.example.com"] }, ["personal"]),
  item("hub", "Docker Hub", {}, ["dev"]),
];

describe("mock item search", () => {
  it("ranks title prefix first and needs every word", () => {
    expect(searchItems(items, "hub", {}, null)).toEqual(["v:hub", "v:gh"]);
    expect(searchItems(items, "gthb", {}, null)).toEqual(["v:gh"]);
    expect(searchItems(items, "example personal", {}, null)).toEqual(["v:mail"]);
    expect(searchItems(items, "example zzz", {}, null)).toEqual([]);
    expect(searchItems(items, "o", {}, 1)).toHaveLength(1);
  });

  it("finds a card by brand and last 4 digits, not by the rest of its number", () => {
    const card = {
      ...item("card", "Travel", { brand: "Visa" }),
      kind: "card",
      secrets: { number: "4111 1111 1111 4242", cvv: "987" },
    } as StoredItem;
    expect(searchItems([card, ...items], "visa 4242", {}, null)).toEqual(["v:card"]);
    expect(searchItems([card], "1111", {}, null)).toEqual([]);
    expect(searchItems([card], "987", {}, null)).toEqual([]);
  });
});
