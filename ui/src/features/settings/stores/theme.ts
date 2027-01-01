import { create } from "zustand";

export type Theme = "system" | "light" | "dark";

const STORAGE_KEY = "rs-pass.theme";
const DARK_QUERY = "(prefers-color-scheme: dark)";

interface ThemeState {
  theme: Theme;
  setTheme: (theme: Theme) => void;
}

function isTheme(value: unknown): value is Theme {
  return value === "system" || value === "light" || value === "dark";
}

function readStored(): Theme {
  try {
    const value = localStorage.getItem(STORAGE_KEY);
    return isTheme(value) ? value : "system";
  } catch {
    return "system";
  }
}

function persist(theme: Theme) {
  try {
    localStorage.setItem(STORAGE_KEY, theme);
  } catch {
    // Storage unavailable: choice lasts until reload.
  }
}

function apply(theme: Theme) {
  const dark = theme === "dark" || (theme === "system" && matchMedia(DARK_QUERY).matches);
  document.documentElement.classList.toggle("dark", dark);
}

const useThemeStore = create<ThemeState>()((set) => ({
  theme: "system",
  setTheme: (theme) => {
    persist(theme);
    set({ theme });
  },
}));

export function useTheme() {
  const theme = useThemeStore((s) => s.theme);
  const setTheme = useThemeStore((s) => s.setTheme);
  return { theme, setTheme };
}

/** Loads the stored theme, keeps the `dark` class on <html> in sync. Call once before render. */
export function initTheme(): () => void {
  useThemeStore.setState({ theme: readStored() });
  const sync = () => apply(useThemeStore.getState().theme);
  sync();
  const unsubscribe = useThemeStore.subscribe(sync);
  const query = matchMedia(DARK_QUERY);
  query.addEventListener("change", sync);
  return () => {
    unsubscribe();
    query.removeEventListener("change", sync);
  };
}
