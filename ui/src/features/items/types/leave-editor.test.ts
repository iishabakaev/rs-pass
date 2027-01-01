import { describe, expect, it } from "vitest";
import { leavesEditor } from "./leave-editor";

const at = (pathname: string, search: Record<string, string> = {}) => ({ pathname, search });

describe("leavesEditor", () => {
  it("keeps the editor on search-only changes", () => {
    expect(
      leavesEditor(
        at("/items/new", { type: "login" }),
        at("/items/new", { type: "login", q: "/git" }),
      ),
    ).toBe(false);
    expect(leavesEditor(at("/items/a/edit"), at("/items/a/edit", { kind: "card" }))).toBe(false);
  });

  it("leaves on another route or another new-item kind", () => {
    expect(leavesEditor(at("/items/new", { type: "login" }), at("/items", { kind: "card" }))).toBe(
      true,
    );
    expect(
      leavesEditor(at("/items/new", { type: "login" }), at("/items/new", { type: "card" })),
    ).toBe(true);
    expect(leavesEditor(at("/items/a/edit"), at("/settings"))).toBe(true);
  });
});
