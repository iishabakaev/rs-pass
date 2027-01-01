import { useSyncExternalStore } from "react";

function mediaStore(media: string) {
  return {
    subscribe: (onChange: () => void) => {
      const query = matchMedia(media);
      query.addEventListener("change", onChange);
      return () => query.removeEventListener("change", onChange);
    },
    matches: () => matchMedia(media).matches,
  };
}

/** Tailwind `md`: rail layout from here up, phone layout below. */
const WIDE = mediaStore("(min-width: 48rem)");
/** Tailwind `lg`: item sidebar and two-column Settings from here up. */
const LARGE = mediaStore("(min-width: 64rem)");

/** Mount only one layout's navigation: hidden copies duplicate landmarks for screen readers. */
export function useWideLayout(): boolean {
  return useSyncExternalStore(WIDE.subscribe, WIDE.matches);
}

export function useLargeLayout(): boolean {
  return useSyncExternalStore(LARGE.subscribe, LARGE.matches);
}
