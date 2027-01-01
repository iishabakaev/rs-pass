import { fileURLToPath, URL } from "node:url";
import { lingui } from "@lingui/vite-plugin";
import tailwindcss from "@tailwindcss/vite";
import { tanstackRouter } from "@tanstack/router-plugin/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// Mobile dev (`cargo tauri android|ios dev`): the device loads the dev server from the host's
// network address in TAURI_DEV_HOST; HMR then needs its own port (docs/tech/mobile.md).
const mobileHost = process.env.TAURI_DEV_HOST;

export default defineConfig({
  plugins: [
    tanstackRouter({ target: "react", autoCodeSplitting: true }),
    react(),
    lingui({ macroTransform: true }),
    tailwindcss(),
  ],
  resolve: {
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    host: mobileHost || false,
    hmr: mobileHost ? { protocol: "ws", host: mobileHost, port: 1421 } : undefined,
  },
  build: { target: "es2023" },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
    setupFiles: ["src/test-setup.ts"],
    // A fresh VM context per file, not a worker process each: about half the CPU time.
    pool: "vmThreads",
  },
});
