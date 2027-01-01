import { join } from "node:path";
import { Browser, detectBrowserPlatform, install } from "@puppeteer/browsers";
import { launch, type Browser as Session } from "puppeteer-core";
import { FIREFOX_EXTENSION_DIR, FIREFOX_EXTENSION_ID, installFirefoxHost, ROOT } from "./harness";

/** Pinned Firefox release for the browser integration tests. */
const FIREFOX_BUILD = "stable_158.0";
/** Fixed `moz-extension://` host (Firefox picks a random one per profile otherwise). */
export const FIREFOX_UUID = "5c3f6a43-4d0b-4b8e-9b55-2c1f3e0f9a11";

/**
 * Headless Firefox over WebDriver BiDi with the extension installed temporarily.
 * `HOME` is scratch: Firefox reads the native host manifest only from `$HOME/.mozilla`.
 */
export async function launchFirefox(scratch: string, data: string): Promise<Session> {
  const platform = detectBrowserPlatform();
  if (!platform) throw new Error("unsupported platform for Firefox download");
  const firefox = await install({
    browser: Browser.FIREFOX,
    buildId: FIREFOX_BUILD,
    platform,
    // Rust cache pruning can restore a Firefox directory without its executable.
    cacheDir: join(process.env.RUNNER_TEMP || join(ROOT, "target"), "e2e-browsers"),
  });
  const home = join(scratch, "home");
  installFirefoxHost(home);
  const session = await launch({
    browser: "firefox",
    executablePath: firefox.executablePath,
    headless: true,
    // BiDi refuses to navigate to `moz-extension://` without it.
    args: ["--remote-allow-system-access"],
    userDataDir: join(scratch, "firefox-profile"),
    env: { ...process.env, HOME: home, RS_PASS_DATA_DIR: data },
    extraPrefsFirefox: {
      "extensions.webextensions.uuids": JSON.stringify({ [FIREFOX_EXTENSION_ID]: FIREFOX_UUID }),
    },
  });
  await session.installExtension(FIREFOX_EXTENSION_DIR);
  return session;
}
