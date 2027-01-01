import { fileURLToPath, URL } from "node:url";
import { lingui } from "@lingui/vite-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [lingui({ macroTransform: true })],
  resolve: {
    alias: {
      "@": fileURLToPath(new URL(".", import.meta.url)),
      "@ui": fileURLToPath(new URL("../ui/src", import.meta.url)),
    },
    dedupe: ["react", "react-dom"],
  },
  test: {
    environment: "jsdom",
    include: ["{features,lib}/**/*.test.ts"],
    setupFiles: ["test-setup.ts"],
    // A fresh VM context per file, not a worker process each: about a third less CPU time.
    pool: "vmThreads",
  },
});
