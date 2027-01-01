import { expect, it } from "vitest";
import { uiIdleLockMinutes } from "./useAutoLock";

it("runs the UI idle timer on phones and in the browser mock, not in desktop Tauri", () => {
  expect(uiIdleLockMinutes(true, "ios", 5)).toBe(5);
  expect(uiIdleLockMinutes(true, "android", 5)).toBe(5);
  expect(uiIdleLockMinutes(true, "desktop", 5)).toBe(0);
  expect(uiIdleLockMinutes(true, undefined, 5)).toBe(0);
  expect(uiIdleLockMinutes(false, undefined, 5)).toBe(5);
});
