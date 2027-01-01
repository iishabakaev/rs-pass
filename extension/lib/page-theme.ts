/**
 * The app's palette (`ui/src/index.css`, popover surface) as hex for UI inside web pages: a
 * closed shadow root cannot load the app's stylesheet. Change both together.
 */
export const PAGE_THEME = {
  light: {
    background: "#ffffff",
    foreground: "#0a0a0a",
    muted: "#f5f5f5",
    "muted-foreground": "#636363",
    border: "#e5e5e5",
    input: "#e5e5e5",
    primary: "#171717",
    "primary-foreground": "#fafafa",
    brand: "#e2550c",
    ring: "#e2550c",
  },
  dark: {
    background: "#171717",
    foreground: "#fafafa",
    muted: "#262626",
    "muted-foreground": "#a1a1a1",
    border: "#2e2e2e",
    input: "#3a3a3a",
    primary: "#e5e5e5",
    "primary-foreground": "#171717",
    brand: "#ff8a3d",
    ring: "#ff8a3d",
  },
} as const;

type Palette = Record<keyof (typeof PAGE_THEME)["light"], string>;

/** `--name: value` declarations of one palette; `!important` so page CSS on the host element
 * cannot recolour the UI (an inner important declaration beats the page's). */
export function css(vars: Palette): string {
  return Object.entries(vars)
    .map(([name, value]) => `--${name}: ${value} !important;`)
    .join(" ");
}

/** Custom properties on the shadow host, dark with the page's colour scheme; rules use `var(--…)`
 * (`all: initial` on the host leaves custom properties alone). */
export const THEME_CSS = `
:host { ${css(PAGE_THEME.light)} }
@media (prefers-color-scheme: dark) { :host { ${css(PAGE_THEME.dark)} } }
`;
