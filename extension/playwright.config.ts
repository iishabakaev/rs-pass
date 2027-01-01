import { defineConfig } from "@playwright/test";

/**
 * Real-browser E2E against the desktop app: `mise run e2e:extension` (project `chromium`),
 * `mise run e2e:extension:firefox` (project `firefox`, Linux; Firefox driven by Puppeteer).
 */
export default defineConfig({
  testDir: "e2e",
  timeout: 120_000,
  workers: 1,
  reporter: [["list"]],
  outputDir: ".e2e-results",
  projects: [
    { name: "chromium", testIgnore: "firefox.spec.ts" },
    {
      name: "firefox",
      testMatch: "firefox.spec.ts",
      outputDir: "../target/e2e-extension-firefox-artifacts",
    },
  ],
});
