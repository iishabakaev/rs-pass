import { describe, expect, it } from "vitest";
import {
  acceleratorFromKey,
  DEFAULT_QUICK_SHORTCUT,
  formatAccelerator,
  keyPlatform,
  primaryKey,
} from "./shortcuts";

const press = (code: string, mods: Partial<Record<"meta" | "ctrl" | "alt" | "shift", true>>) => ({
  code,
  metaKey: !!mods.meta,
  ctrlKey: !!mods.ctrl,
  altKey: !!mods.alt,
  shiftKey: !!mods.shift,
});

describe("formatAccelerator", () => {
  it("shows the OS notation", () => {
    expect(formatAccelerator(DEFAULT_QUICK_SHORTCUT, "mac")).toBe("⌘⇧\\");
    expect(formatAccelerator(DEFAULT_QUICK_SHORTCUT, "windows")).toBe("Ctrl+Shift+\\");
    expect(formatAccelerator("CmdOrCtrl+Alt+P", "linux")).toBe("Ctrl+Alt+P");
    expect(formatAccelerator("CmdOrCtrl+Backspace", "mac")).toBe("⌘⌫");
    expect(formatAccelerator("CmdOrCtrl+Backspace", "windows")).toBe("Ctrl+Backspace");
    expect(formatAccelerator("Super+Digit3", "windows")).toBe("Win+3");
    expect(formatAccelerator("Ctrl+Option+ArrowUp", "mac")).toBe("⌃⌥↑");
  });

  it("accepts hand-written prefs and returns unknown text unchanged", () => {
    expect(formatAccelerator("cmdorctrl+shift+k", "linux")).toBe("Ctrl+Shift+K");
    expect(formatAccelerator("Hyper+K", "linux")).toBe("Hyper+K");
  });
});

describe("acceleratorFromKey", () => {
  it("maps the primary modifier to CmdOrCtrl", () => {
    expect(acceleratorFromKey(press("KeyP", { ctrl: true, alt: true }), "windows")).toBe(
      "CmdOrCtrl+Alt+P",
    );
    expect(acceleratorFromKey(press("KeyP", { meta: true, alt: true }), "mac")).toBe(
      "CmdOrCtrl+Alt+P",
    );
    expect(acceleratorFromKey(press("Backslash", { ctrl: true, shift: true }), "mac")).toBe(
      "Ctrl+Shift+Backslash",
    );
    expect(acceleratorFromKey(press("F5", { meta: true }), "linux")).toBe("Super+F5");
  });

  it("needs a modifier and a non-modifier key", () => {
    expect(acceleratorFromKey(press("KeyP", {}), "linux")).toBeNull();
    expect(acceleratorFromKey(press("ShiftLeft", { shift: true }), "linux")).toBeNull();
    expect(acceleratorFromKey(press("MetaRight", { meta: true }), "mac")).toBeNull();
  });
});

describe("primaryKey", () => {
  it("is ⌘ on macOS and Ctrl elsewhere, never with Alt", () => {
    expect(primaryKey(press("KeyN", { meta: true }), "mac")).toBe(true);
    expect(primaryKey(press("KeyN", { ctrl: true }), "mac")).toBe(false);
    expect(primaryKey(press("KeyN", { ctrl: true, shift: true }), "linux")).toBe(true);
    expect(primaryKey(press("KeyN", { meta: true }), "windows")).toBe(false);
    expect(primaryKey(press("KeyN", { ctrl: true, alt: true }), "windows")).toBe(false);
  });
});

describe("keyPlatform", () => {
  it("reads the user agent", () => {
    expect(keyPlatform("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")).toBe("mac");
    expect(keyPlatform("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")).toBe("windows");
    expect(keyPlatform("Mozilla/5.0 (X11; Linux x86_64)")).toBe("linux");
  });
});
