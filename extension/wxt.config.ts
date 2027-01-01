import { readFileSync } from "node:fs";
import { fileURLToPath, URL } from "node:url";
import { lingui } from "@lingui/vite-plugin";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "wxt";
import { sourceFiles } from "../mise-tasks/extension/firefox/inputs.ts";

/** Public key; fixes the Chrome id to fcigchdmohjcocmmffjanhfknpfdfeib (native host allowed_origins). */
const CHROME_KEY =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAp92XYgk28GEI8+BDvqJloIQzOT00elwXFvWHH4KklkxHOXu1IDpDf/iUOt/xQIXqVNU5fpDrMEK7F1X+dxLQMOSF1benrkxK9qX3Fy/FmjcErlnGOX++wT5vrLH+TMufaKsFMv7BCUPDVVuRAm7+mLcK7AvLzXE3BgpjoeGeTfhmwc3Phz1RSo26pdqEWoS5Ojp0+uryi51GOKDlTobMtiWmVvx+mpy5GRtA06qsIHxzaxPCgCYxOb1UUj0FwKh31Q5+2otaE8/GGkM1tBsVThJWR+cYpgvibpr3yDBYkqt8p5V5vXXvhyaawloLYFr5sEL+NXa/47ZaD+xuAdpBhwIDAQAB";

/** Product version: `[workspace.package] version` in Cargo.toml (docs/tech/tooling.md § Release). */
const VERSION = /^\[workspace\.package\][^[]*?^version = "([^"]+)"/m.exec(
  readFileSync(new URL("../Cargo.toml", import.meta.url), "utf8"),
)?.[1];
if (!VERSION) throw new Error("no [workspace.package] version in Cargo.toml");

function extensionVersion(version: string): string {
  // Keep the shipped manifest reproducible. Later stable builds sort after every RC.
  if (version === "0.1.0") return version;
  const [, core, rc] = /^(\d+\.\d+\.\d+)(?:-rc\.([1-9]\d*))?$/.exec(version) ?? [];
  if (
    !core ||
    core === "0.1.0" ||
    core === "0.0.0" ||
    core.split(".").some((part) => /^0\d/.test(part) || Number(part) > 65535) ||
    Number(rc ?? 0) >= 65535
  ) {
    throw new Error(`Unsupported extension version: ${version}`);
  }
  return `${core}.${rc ?? 65535}`;
}

const browserVersion = extensionVersion(VERSION);
const ios = process.env.RS_PASS_SAFARI_IOS === "1";
export default defineConfig({
  ...(ios && { filterEntrypoints: ["background", "content", "frame", "popup"] }),
  modules: ["@wxt-dev/module-react"],
  imports: false,
  manifestVersion: 3,
  hooks: {
    "zip:start"({ config }) {
      if (config.zip.zipSources) {
        config.zip.includeSources = sourceFiles(config.zip.sourcesRoot);
      }
    },
  },
  zip: {
    artifactTemplate: `rs-pass-${VERSION}-{{browser}}.zip`,
    sourcesTemplate: `rs-pass-${VERSION}-sources.zip`,
    sourcesRoot: fileURLToPath(new URL("..", import.meta.url)),
    includeSources: [],
  },
  manifest: ({ browser }) => ({
    name: "__MSG_extName__",
    version: browser === "safari" ? VERSION : browserVersion,
    ...(browser === "chrome" && browserVersion !== VERSION && { version_name: VERSION }),
    description: "__MSG_extDescription__",
    default_locale: "en",
    permissions: [
      "nativeMessaging",
      "activeTab",
      "storage",
      ...(ios ? [] : ["contextMenus"]),
      ...(!ios && browser === "safari" ? (["alarms"] as const) : []),
    ],
    ...(ios && { host_permissions: ["http://*/*", "https://*/*"] }),
    action: { default_title: "__MSG_extName__" },
    // Rebindable in the browser (chrome://extensions/shortcuts, Firefox add-on manager).
    ...(!ios && {
      commands: {
        "fill-login": {
          suggested_key: { default: "Ctrl+Shift+L", mac: "Command+Shift+L" },
          description: "__MSG_commandFillLogin__",
        },
      },
    }),
    ...(browser === "firefox"
      ? {
          browser_specific_settings: {
            gecko: {
              id: "rs-pass@rs-pass.dev",
              strict_min_version: "140.0",
              data_collection_permissions: { required: ["none"] },
            },
          },
        }
      : browser === "safari"
        ? // Grayscale: Safari tints it like its own toolbar icons (docs/tech/brand.md).
          {
            action: {
              default_title: "__MSG_extName__",
              default_icon: Object.fromEntries(
                [16, 19, 32, 38].map((s) => [s, `toolbar/${s}x${s}.png`]),
              ),
            },
          }
        : { key: CHROME_KEY }),
  }),
  vite: () => ({
    plugins: [lingui({ macroTransform: true }), tailwindcss()],
    resolve: {
      alias: { "@ui": fileURLToPath(new URL("../ui/src", import.meta.url)) },
      dedupe: ["react", "react-dom"],
    },
    build: { target: "es2023" },
  }),
});
