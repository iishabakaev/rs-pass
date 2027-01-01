import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testMatch: "**/web-vault.spec.ts",
  timeout: 180_000,
  workers: 1,
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
