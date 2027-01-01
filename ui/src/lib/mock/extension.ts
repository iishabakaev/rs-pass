import type { Backend, BrowserFamily, ExtensionSettings } from "../backend";

type ExtensionCommands = Pick<
  Backend,
  | "extensionSettings"
  | "extensionInstall"
  | "extensionUnpair"
  | "extensionFolder"
  | "extensionFirefoxPackage"
  | "extensionShowFolder"
>;

/** Browser stand-in: manifests are simulated; pairing itself is a native dialog. */
export function extensionCommands(): ExtensionCommands {
  const installed: Record<BrowserFamily, boolean> = { chromium: false, firefox: false };
  let paired = [
    {
      id: "mock-installation",
      origin: "chrome-extension://fcigchdmohjcocmmffjanhfknpfdfeib/",
      browser: "chrome",
      paired_at: new Date().toISOString(),
    },
  ];
  const settings = (): ExtensionSettings => ({
    supported: true,
    host_found: true,
    bridge_failed: false,
    chromium: installed.chromium,
    firefox: installed.firefox,
    paired,
  });
  return {
    extensionSettings: async () => settings(),
    extensionInstall: async (family, enabled) => {
      installed[family] = enabled;
      return settings();
    },
    extensionFolder: async (family) =>
      `/Applications/rs-pass.app/Contents/Resources/extension/${family === "firefox" ? "firefox" : "chrome"}`,
    extensionFirefoxPackage: async () =>
      localStorage.getItem("rs-pass:mock-firefox-unsigned") === "true"
        ? null
        : "/Applications/rs-pass.app/Contents/Resources/extension/firefox/rs-pass.xpi",
    extensionShowFolder: async () => null,
    extensionUnpair: async (id) => {
      paired = paired.filter((p) => p.id !== id);
      return settings();
    },
  };
}
