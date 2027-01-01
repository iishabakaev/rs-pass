type MenuAction = "none" | "move" | "choose" | "close";

/** Keyboard handling for a list with `count` entries; `active` is -1 when nothing is highlighted. */
export function menuKey(
  key: string,
  active: number,
  count: number,
): { active: number; action: MenuAction } {
  switch (key) {
    case "ArrowDown":
      return { active: count ? (active + 1) % count : -1, action: "move" };
    case "ArrowUp":
      return { active: count ? (active <= 0 ? count - 1 : active - 1) : -1, action: "move" };
    case "Enter":
      return active >= 0 ? { active, action: "choose" } : { active, action: "none" };
    case "Escape":
      return { active: -1, action: "close" };
    default:
      return { active, action: "none" };
  }
}
