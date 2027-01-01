import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { PAGE_THEME } from "./page-theme";
import { PROMPT_CSS } from "./prompt-styles";

const APP_CSS = readFileSync(join(import.meta.dirname, "../../ui/src/index.css"), "utf8");

/** The app token each in-page colour stands for (the in-page UI sits on the popover surface). */
const TOKEN: Record<keyof typeof PAGE_THEME.light, string> = {
  background: "popover",
  foreground: "popover-foreground",
  muted: "muted",
  "muted-foreground": "muted-foreground",
  border: "border",
  input: "input",
  primary: "primary",
  "primary-foreground": "primary-foreground",
  brand: "brand",
  ring: "brand",
};

type Rgb = [number, number, number];

/** OKLCH (Björn Ottosson's OKLab) to gamma-encoded sRGB 0–255. */
function oklchToRgb(l: number, c: number, h: number): Rgb {
  const a = c * Math.cos((h * Math.PI) / 180);
  const b = c * Math.sin((h * Math.PI) / 180);
  const [lc, mc, sc] = [
    l + 0.3963377774 * a + 0.2158037573 * b,
    l - 0.1055613458 * a - 0.0638541728 * b,
    l - 0.0894841775 * a - 1.291485548 * b,
  ].map((v) => v ** 3) as Rgb;
  const linear = [
    4.0767416621 * lc - 3.3077115913 * mc + 0.2309699292 * sc,
    -1.2684380046 * lc + 2.6097574011 * mc - 0.3413193965 * sc,
    -0.0041960863 * lc - 0.7034186147 * mc + 1.707614701 * sc,
  ];
  return linear.map((v) => {
    const x = Math.min(1, Math.max(0, v));
    return 255 * (x <= 0.0031308 ? 12.92 * x : 1.055 * x ** (1 / 2.4) - 0.055);
  }) as Rgb;
}

const hexToRgb = (hex: string): Rgb =>
  [1, 3, 5].map((i) => Number.parseInt(hex.slice(i, i + 2), 16)) as Rgb;

/** `--name` of one theme block, composited over `under` when it has alpha. */
function appColour(block: string, name: string, under?: Rgb): Rgb {
  const m = new RegExp(`--${name}: oklch\\(([\\d.]+) ([\\d.]+) ([\\d.]+)(?: / (\\d+)%)?\\)`).exec(
    block,
  );
  if (!m) throw new Error(`--${name} not found`);
  const rgb = oklchToRgb(Number(m[1]), Number(m[2]), Number(m[3]));
  const alpha = m[4] === undefined ? 1 : Number(m[4]) / 100;
  return rgb.map((v, i) => alpha * v + (1 - alpha) * (under?.[i] ?? 0)) as Rgb;
}

const blocks = {
  light: /:root \{([^}]*)\}/.exec(APP_CSS)?.[1] ?? "",
  dark: /\.dark \{([^}]*)\}/.exec(APP_CSS)?.[1] ?? "",
};

describe("in-page palette", () => {
  for (const scheme of ["light", "dark"] as const) {
    it(`matches ui/src/index.css (${scheme})`, () => {
      const palette = PAGE_THEME[scheme];
      const surface = hexToRgb(palette.background);
      for (const [key, token] of Object.entries(TOKEN)) {
        const want = appColour(blocks[scheme], token, surface);
        const got = hexToRgb(palette[key as keyof typeof palette]);
        for (const [i, v] of got.entries())
          expect(Math.abs(v - (want[i] ?? 0)), key).toBeLessThanOrEqual(2);
      }
    });
  }

  it("focus ring is the app's ring (brand), not a page blue", () => {
    // jsdom computes no `:focus-visible` outline from shadow-root CSS: check the rule itself.
    expect(PROMPT_CSS).toContain("button:focus-visible { outline: 2px solid var(--ring);");
    expect(PROMPT_CSS).toContain(`--ring: ${PAGE_THEME.light.ring} !important;`);
    expect(PROMPT_CSS).toContain(`--ring: ${PAGE_THEME.dark.ring} !important;`);
    expect(PROMPT_CSS).not.toMatch(/#2563eb/i);
  });
});
