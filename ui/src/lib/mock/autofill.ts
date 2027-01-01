import { type AutofillInfo, type Backend, BackendError, type Platform } from "../backend";

type AutofillCommands = Pick<
  Backend,
  "autofillInfo" | "autofillOpenSettings" | "autofillSetSuggestLocked"
>;

const PLATFORMS: readonly Platform[] = ["desktop", "android", "ios"];
/** `localStorage` key that makes the mock act as a phone (e2e `addInitScript`, browser dev). */
export const MOCK_PLATFORM_KEY = "rs-pass:mock-platform";

/** Platform the mock reports: `localStorage[MOCK_PLATFORM_KEY]`, else `VITE_MOCK_PLATFORM`. */
export function mockPlatform(): Platform {
  let stored: string | null = null;
  try {
    stored = globalThis.localStorage?.getItem(MOCK_PLATFORM_KEY) ?? null;
  } catch {
    // Storage blocked: fall through to the env flag.
  }
  const value = stored ?? import.meta.env.VITE_MOCK_PLATFORM;
  return PLATFORMS.find((p) => p === value) ?? "desktop";
}

/** Phones: "Open system settings" selects rs-pass as the provider; desktop has none. */
export function autofillCommands(platform: Platform): AutofillCommands {
  const supported = platform !== "desktop";
  let enabled = false;
  let suggestLocked = true;
  return {
    autofillInfo: async (): Promise<AutofillInfo> => ({
      platform,
      supported,
      enabled,
      suggest_locked: suggestLocked,
    }),
    autofillOpenSettings: async () => {
      if (!supported) throw new BackendError("autofill_unavailable");
      enabled = true;
      return null;
    },
    autofillSetSuggestLocked: async (on) => {
      suggestLocked = on;
      return null;
    },
  };
}
