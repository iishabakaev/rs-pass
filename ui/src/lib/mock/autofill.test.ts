import { afterEach, describe, expect, it } from "vitest";
import { BackendError } from "../backend";
import { autofillCommands, MOCK_PLATFORM_KEY, mockPlatform } from "./autofill";

afterEach(() => localStorage.removeItem(MOCK_PLATFORM_KEY));

describe("mock autofill", () => {
  it("reads the platform from localStorage, desktop otherwise", () => {
    expect(mockPlatform()).toBe("desktop");
    localStorage.setItem(MOCK_PLATFORM_KEY, "android");
    expect(mockPlatform()).toBe("android");
    localStorage.setItem(MOCK_PLATFORM_KEY, "symbian");
    expect(mockPlatform()).toBe("desktop");
  });

  it("has no provider on desktop", async () => {
    const autofill = autofillCommands("desktop");
    expect(await autofill.autofillInfo()).toMatchObject({ supported: false, enabled: false });
    await expect(autofill.autofillOpenSettings()).rejects.toBeInstanceOf(BackendError);
  });

  it("turns on from system settings and keeps the suggest setting", async () => {
    const autofill = autofillCommands("ios");
    expect(await autofill.autofillInfo()).toMatchObject({ enabled: false, suggest_locked: true });
    await autofill.autofillOpenSettings();
    await autofill.autofillSetSuggestLocked(false);
    expect(await autofill.autofillInfo()).toEqual({
      platform: "ios",
      supported: true,
      enabled: true,
      suggest_locked: false,
    });
  });
});
