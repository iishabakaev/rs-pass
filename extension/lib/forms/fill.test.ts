import { describe, expect, it, vi } from "vitest";
import { fillLogin, setInputValue } from "./fill";

describe("setInputValue", () => {
  it("sets the value through the native setter and fires input + change", () => {
    const el = document.createElement("input");
    document.body.append(el);
    // Simulate a framework that shadows `value` on the instance (React does this to track edits).
    let tracked = "";
    Object.defineProperty(el, "value", {
      configurable: true,
      get: () => tracked,
      set: (v: string) => {
        tracked = `instance:${v}`;
      },
    });
    const events: string[] = [];
    el.addEventListener("input", (e) => events.push(`${e.type}:${e.bubbles}`));
    el.addEventListener("change", (e) => events.push(`${e.type}:${e.bubbles}`));
    setInputValue(el, "secret");
    expect(tracked).toBe("");
    const native = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.get;
    expect(native?.call(el)).toBe("secret");
    expect(events).toEqual(["input:true", "change:true"]);
  });
});

describe("fillLogin", () => {
  it("fills only fields that exist and have values", () => {
    const username = document.createElement("input");
    const password = document.createElement("input");
    const onInput = vi.fn();
    password.addEventListener("input", onInput);
    const filled = fillLogin(
      { username, password, totp: null },
      { username: null, password: "pw", totp: "123456" },
    );
    expect(filled).toBe(true);
    expect(username.value).toBe("");
    expect(password.value).toBe("pw");
    expect(onInput).toHaveBeenCalledOnce();
  });

  it("reports nothing filled", () => {
    expect(
      fillLogin(
        { username: null, password: null, totp: null },
        { username: "u", password: "p", totp: null },
      ),
    ).toBe(false);
  });
});
