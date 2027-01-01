import { defineConfig } from "@lingui/conf";

export default defineConfig({
  sourceLocale: "en",
  locales: ["en", "ru"],
  fallbackLocales: { default: "en" },
  catalogs: [
    {
      path: "<rootDir>/locales/{locale}/messages",
      include: ["<rootDir>/entrypoints", "<rootDir>/features", "<rootDir>/lib"],
      exclude: ["**/*.test.*"],
    },
  ],
});
