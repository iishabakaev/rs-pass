// SPDX-License-Identifier: MPL-2.0

import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: ".",
  testMatch: "*.spec.ts",
  timeout: 30_000,
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  reporter: [["list"]],
  outputDir: "../../../target/connect-sdk-browser-artifacts",
  use: { browserName: "chromium", headless: true, trace: "off" },
});
