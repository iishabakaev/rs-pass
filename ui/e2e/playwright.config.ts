import { spawnSync } from "node:child_process";
import { defineConfig, devices } from "@playwright/test";

// Own port: 1420 belongs to `mise run dev` / `cargo tauri dev`. A second run in the same checkout
// takes another port (`E2E_PORT`): bundle and results are kept per port.
const PORT = process.env.E2E_PORT ?? "1430";
const URL = `http://127.0.0.1:${PORT}`;
// Playwright's readiness probe must reach this checkout's preview even behind an HTTP proxy.
const noProxy = [process.env.no_proxy ?? process.env.NO_PROXY, "127.0.0.1"]
  .filter(Boolean)
  .join(",");
process.env.no_proxy = noProxy;
process.env.NO_PROXY = noProxy;
const VITE = "pnpm --filter @rs-pass/ui exec vite";
const LISTEN = `--host 127.0.0.1 --port ${PORT} --strictPort`;
// Relative to ui/; not ui/dist, which the desktop e2e build serves.
const BUNDLE = `e2e/dist/${PORT}`;
const DEV = !!process.env.E2E_DEV;

const portBusy = () =>
  spawnSync(process.execPath, [
    "-e",
    `require("net").connect(${PORT}, "127.0.0.1").on("connect", () => process.exit(0)).on("error", () => process.exit(1))`,
  ]).status === 0;

// Playwright empties the output directory before it finds the port busy, which breaks the run
// already using it. Runner only: the workers load this file too, with the server up.
if (!DEV && !process.env.TEST_WORKER_INDEX && portBusy()) {
  throw new Error(`port ${PORT} is in use (another e2e run?): set E2E_PORT`);
}

/** UI flows against a production bundle (`vite preview`) with the in-browser mock backend:
 * `mise run e2e:ui`. `E2E_DEV=1`: the Vite dev server instead, reused if already running. */
export default defineConfig({
  testDir: "specs",
  // Several screens per flow, each scanned in both themes on shared CI runners.
  timeout: process.env.CI ? 60_000 : 30_000,
  fullyParallel: true,
  workers: "75%",
  forbidOnly: !!process.env.CI,
  reporter: [["list"]],
  outputDir: `.e2e-results/${PORT}`,
  use: { baseURL: URL, trace: "retain-on-failure", ...devices["Desktop Chrome"] },
  webServer: {
    url: URL,
    timeout: 60_000,
    ...(DEV
      ? { command: `${VITE} ${LISTEN}`, reuseExistingServer: !process.env.CI }
      : {
          command: `${VITE} build --outDir ${BUNDLE} && ${VITE} preview --outDir ${BUNDLE} ${LISTEN}`,
          // A server already on the port would serve a stale bundle.
          reuseExistingServer: false,
        }),
  },
});
