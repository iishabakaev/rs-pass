import { useLayoutEffect } from "react";
import { type NavBarContent, useNavBarStore } from "./nav-bar";

const SLOTS = ["start", "title", "end"] as const;

/** Puts screen content into the phone top bar while mounted; instances may fill different slots. */
export function NavBar({ start, title, end }: NavBarContent) {
  useLayoutEffect(() => {
    const content: NavBarContent = { start, title, end };
    const filled = SLOTS.filter((slot) => content[slot] !== undefined);
    const patch = (clear: boolean) =>
      Object.fromEntries(filled.map((slot) => [slot, clear ? undefined : content[slot]]));
    useNavBarStore.setState(patch(false));
    return () => useNavBarStore.setState(patch(true));
  }, [start, title, end]);
  return null;
}
