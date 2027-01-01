import { beforeEach, describe, expect, it, vi } from "vitest";
import { InlineMenu } from "./inline-menu";
import { menuKey } from "./menu-state";

const key = (k: string, isTrusted = true) => ({ key: k, isTrusted }) as KeyboardEvent;

describe("menuKey", () => {
  it("wraps arrows and only chooses a highlighted entry", () => {
    expect(menuKey("ArrowDown", -1, 3)).toEqual({ active: 0, action: "move" });
    expect(menuKey("ArrowDown", 2, 3)).toEqual({ active: 0, action: "move" });
    expect(menuKey("ArrowUp", -1, 3)).toEqual({ active: 2, action: "move" });
    expect(menuKey("ArrowUp", 0, 3)).toEqual({ active: 2, action: "move" });
    expect(menuKey("Enter", -1, 3).action).toBe("none");
    expect(menuKey("Enter", 1, 3)).toEqual({ active: 1, action: "choose" });
    expect(menuKey("Escape", 1, 3)).toEqual({ active: -1, action: "close" });
    expect(menuKey("a", 1, 3)).toEqual({ active: 1, action: "none" });
  });
});

describe("InlineMenu", () => {
  let input: HTMLInputElement;
  let menu: InlineMenu;
  const entries = [
    { key: "1", title: "Bank", subtitle: "alice" },
    { key: "2", title: "Bank (work)", subtitle: "bob" },
  ];

  beforeEach(() => {
    document.documentElement.querySelectorAll("rs-pass-menu").forEach((n) => {
      n.remove();
    });
    input = document.createElement("input");
    document.body.append(input);
    menu = new InlineMenu(document);
  });

  it("renders into a closed shadow root", () => {
    menu.show(input, entries, () => {});
    const host = document.querySelector("rs-pass-menu") as HTMLElement;
    expect(host).not.toBeNull();
    expect(host.shadowRoot).toBeNull();
    expect(menu.state).toEqual({ titles: ["Bank", "Bank (work)"], active: -1, open: true });
  });

  it("navigates with arrows and chooses with Enter", () => {
    const onChoose = vi.fn();
    menu.show(input, entries, onChoose);
    expect(menu.handleKey(key("ArrowDown"))).toBe(true);
    expect(menu.handleKey(key("ArrowDown"))).toBe(true);
    expect(menu.state.active).toBe(1);
    expect(menu.handleKey(key("Enter"))).toBe(true);
    expect(onChoose).toHaveBeenCalledWith(entries[1]);
    expect(menu.state.open).toBe(false);
    expect(document.querySelector("rs-pass-menu")).toBeNull();
  });

  it("keeps the highlight when the same field's menu is refreshed", () => {
    const onChoose = vi.fn();
    menu.show(input, entries, onChoose);
    menu.handleKey(key("ArrowDown"));
    menu.handleKey(key("ArrowDown"));
    // A second suggest for the same field (content script start, unlock) re-shows the menu.
    menu.show(input, [...entries].reverse(), onChoose);
    expect(menu.state.active).toBe(0);
    expect(menu.handleKey(key("Enter"))).toBe(true);
    expect(onChoose).toHaveBeenCalledWith(entries[1]);
  });

  it("keeps page-dispatched keys from steering or choosing an inline result", () => {
    const onChoose = vi.fn();
    menu.show(input, entries, onChoose);
    menu.handleKey(key("ArrowDown"));
    expect(menu.handleKey(key("ArrowDown", false))).toBe(false);
    menu.handleKey(key("Enter", false));
    expect(onChoose).not.toHaveBeenCalled();
    menu.handleKey(key("Enter"));
    expect(onChoose).toHaveBeenCalledWith(entries[0]);
  });

  it("chooses nothing while page CSS makes the menu see-through (clickjacking)", () => {
    const onChoose = vi.fn();
    menu.show(input, entries, onChoose);
    const host = document.querySelector("rs-pass-menu") as HTMLElement;
    host.style.opacity = "0";
    menu.handleKey(key("ArrowDown"));
    menu.handleKey(key("Enter"));
    expect(onChoose).not.toHaveBeenCalled();
    host.style.opacity = "";
    menu.handleKey(key("Enter"));
    expect(onChoose).toHaveBeenCalledWith(entries[0]);
  });

  it("closes on Escape and lets other keys through", () => {
    menu.show(input, entries, () => {});
    expect(menu.handleKey(key("x"))).toBe(false);
    expect(menu.handleKey(key("Escape"))).toBe(true);
    expect(menu.state.open).toBe(false);
    expect(menu.handleKey(key("ArrowDown"))).toBe(false);
  });

  it("does not open without entries", () => {
    menu.show(input, [], () => {});
    expect(menu.state.open).toBe(false);
  });
});
