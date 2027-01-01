import { create } from "zustand";

/** Order of the item list; `recent` = last copied or revealed on this device. */
export type ItemSort = "title" | "recent" | "modified" | "created";
export type ListDensity = "comfortable" | "compact";

interface ListPrefs {
  sort: ItemSort;
  /** "Recently used" section at the top of All items. */
  recentSection: boolean;
  density: ListDensity;
}

interface ListPrefsState extends ListPrefs {
  set: (prefs: Partial<ListPrefs>) => void;
}

const STORAGE_KEY = "rs-pass.item-list";
const DEFAULTS: ListPrefs = { sort: "title", recentSection: true, density: "comfortable" };
const SORTS: readonly ItemSort[] = ["title", "recent", "modified", "created"];

/** Display preferences of this device; no item data. */
function readStored(): ListPrefs {
  try {
    const raw: unknown = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "{}");
    const value = (raw ?? {}) as Partial<Record<keyof ListPrefs, unknown>>;
    return {
      sort: SORTS.includes(value.sort as ItemSort) ? (value.sort as ItemSort) : DEFAULTS.sort,
      recentSection:
        typeof value.recentSection === "boolean" ? value.recentSection : DEFAULTS.recentSection,
      density: value.density === "compact" ? "compact" : DEFAULTS.density,
    };
  } catch {
    return DEFAULTS;
  }
}

export const useListPrefs = create<ListPrefsState>()((set, get) => ({
  ...readStored(),
  set: (prefs) => {
    set(prefs);
    const { sort, recentSection, density } = get();
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify({ sort, recentSection, density }));
    } catch {
      // Storage unavailable: the choice lasts until reload.
    }
  },
}));
