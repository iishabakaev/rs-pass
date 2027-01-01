import { join } from "node:path";
import { browser } from "@wdio/globals";
import { ARTIFACTS, BIN, DRIVER_PORT, startSession, stopSession } from "./harness.ts";

/** Desktop GUI E2E through tauri-driver (Linux WebKitWebDriver): `mise run e2e:desktop`. */
export const config: WebdriverIO.Config = {
  runner: "local",
  hostname: "127.0.0.1",
  port: DRIVER_PORT,
  specs: ["./specs/*.e2e.ts"],
  // One app per spec, each with its own data dir, X server and tauri-driver.
  maxInstances: 1,
  // `tauri:options` is tauri-driver's vendor capability, unknown to wdio's types.
  capabilities: [
    { "tauri:options": { application: join(BIN, "rs-pass-desktop") } } as WebdriverIO.Capabilities,
  ],
  logLevel: "warn",
  bail: 0,
  // Ceiling for slow runners; Argon2 is optimised in debug builds too (docs/tech/tooling.md § Disk).
  waitforTimeout: 60_000,
  connectionRetryTimeout: 120_000,
  connectionRetryCount: 0,
  framework: "mocha",
  reporters: ["spec"],
  mochaOpts: { ui: "bdd", timeout: 300_000 },
  beforeSession: startSession,
  afterSession: stopSession,
  afterTest: async (test, _context, { passed }) => {
    if (!passed)
      await browser.saveScreenshot(join(ARTIFACTS, `${test.parent} - ${test.title}.png`));
  },
};
