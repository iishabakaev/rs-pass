import AxeBuilder from "@axe-core/playwright";
import { expect, type Page } from "@playwright/test";

/** WCAG 2.2 A/AA plus axe best practices (landmarks, headings, region). */
const TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"];
/** Floating popups render in a body-level portal, outside landmarks by design. */
const POPUPS = ['[role="menu"]', '[role="listbox"]', '[role="tooltip"]'];

export const SCHEMES = ["light", "dark"] as const;

type Violation = Awaited<ReturnType<AxeBuilder["analyze"]>>["violations"][number];

function describe(screen: string, v: Violation): string {
  const nodes = v.nodes.map((n) => `${n.target.join(" ")} ${n.html.slice(0, 160)}`);
  return `${screen}: ${v.id} (${v.impact}) ${nodes.join(", ")}`;
}

/** Jumps running finite animations and transitions (enter animations, theme colour changes) to
 * their end: axe measures contrast on the final colours. Not waiting: a TOTP ring restarts a 1 s
 * transition every second. Frames between rounds let pending style changes (a scheme change
 * applies on the next frame) and what an animation's end triggers (unmounting a popup) start. */
async function settle(page: Page): Promise<void> {
  await page.evaluate(async () => {
    const frame = () => new Promise(requestAnimationFrame);
    for (let round = 0; round < 5; round++) {
      await frame();
      const running = document
        .getAnimations()
        .filter(
          (a) => a.playState === "running" && a.effect?.getComputedTiming().endTime !== Infinity,
        );
      if (running.length === 0) return;
      for (const a of running) a.finish();
      await frame();
    }
  });
}

async function violations(page: Page): Promise<Violation[]> {
  await settle(page);
  const all = await new AxeBuilder({ page }).withTags(TAGS).disableRules(["region"]).analyze();
  let region = new AxeBuilder({ page }).withRules(["region"]);
  for (const popup of POPUPS) region = region.exclude(popup);
  return [...all.violations, ...(await region.analyze()).violations];
}

/** Checks the screen in both colour schemes (the "system" theme follows the media query), then
 * restores the page's scheme. Fails with a readable list: rule, impact, targets. */
export async function expectAccessible(page: Page, screen: string): Promise<void> {
  const dark = await page.evaluate(() => matchMedia("(prefers-color-scheme: dark)").matches);
  const schemes = dark ? (["dark", "light"] as const) : (["light", "dark"] as const);
  const found: string[] = [];
  for (const colorScheme of schemes) {
    await page.emulateMedia({ colorScheme });
    for (const v of await violations(page)) found.push(describe(`${screen} (${colorScheme})`, v));
  }
  await page.emulateMedia({ colorScheme: schemes[0] });
  expect(found, found.join("\n")).toEqual([]);
}
