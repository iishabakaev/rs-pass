import type { KeyboardEvent } from "react";
import { describe, expect, it } from "vitest";
import { rowShortcut } from "./useRowShortcuts";

const key = (init: Partial<KeyboardEvent>) => ({ code: "KeyC", ...init }) as KeyboardEvent;

describe("row shortcuts", () => {
  it("maps Ctrl/Cmd+C to username, +Shift to password, +Alt to the code", () => {
    expect(rowShortcut(key({ metaKey: true }))).toBe("username");
    expect(rowShortcut(key({ ctrlKey: true, shiftKey: true }))).toBe("password");
    expect(rowShortcut(key({ metaKey: true, altKey: true }))).toBe("code");
  });

  it("ignores plain C and other keys", () => {
    expect(rowShortcut(key({}))).toBeNull();
    expect(rowShortcut(key({ code: "KeyV", metaKey: true }))).toBeNull();
    expect(rowShortcut(key({ metaKey: true, shiftKey: true, altKey: true }))).toBeNull();
  });
});
