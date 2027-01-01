import { afterEach, describe, expect, it } from "vitest";
import { MENU_CSS } from "@/lib/inline-menu/menu-styles";
import { HOST_RESET_CSS, isGenuineInput, markShown, POINTER_DELAY_MS } from "./page-ui-guard";
import { PROMPT_CSS } from "./prompt-styles";

const ev = (type: string, detail = 1, isTrusted = true) =>
  ({ type, detail, isTrusted }) as unknown as Event;

function host(): HTMLElement {
  const el = document.createElement("rs-pass-test");
  document.documentElement.append(el);
  markShown(el, 1_000);
  return el;
}

describe("isGenuineInput", () => {
  afterEach(() => {
    document.querySelectorAll("rs-pass-test").forEach((n) => {
      n.remove();
    });
    document.documentElement.style.opacity = "";
  });

  it("accepts a trusted click on visible UI shown long enough", () => {
    expect(isGenuineInput(ev("click"), host(), 1_000 + POINTER_DELAY_MS)).toBe(true);
  });

  it("rejects synthetic events and detached hosts", () => {
    const h = host();
    expect(isGenuineInput(ev("click", 1, false), h, 10_000)).toBe(false);
    h.remove();
    expect(isGenuineInput(ev("click"), h, 10_000)).toBe(false);
  });

  it("rejects a click while page CSS hides the host or an ancestor", () => {
    const h = host();
    h.style.opacity = "0.01";
    expect(isGenuineInput(ev("click"), h, 10_000)).toBe(false);
    h.style.opacity = "";
    h.style.visibility = "hidden";
    expect(isGenuineInput(ev("keydown", 0), h, 10_000)).toBe(false);
    h.style.visibility = "";
    document.documentElement.style.opacity = "0";
    expect(isGenuineInput(ev("click"), h, 10_000)).toBe(false);
  });

  it("rejects a pointer click right after the UI popped up, not keyboard activation", () => {
    const h = host();
    expect(isGenuineInput(ev("click"), h, 1_000 + POINTER_DELAY_MS - 1)).toBe(false);
    expect(isGenuineInput(ev("click", 0), h, 1_001)).toBe(true);
    expect(isGenuineInput(ev("keydown", 0), h, 1_001)).toBe(true);
  });

  it("fails closed for a host that was never marked shown", () => {
    const el = document.createElement("rs-pass-test");
    document.documentElement.append(el);
    expect(isGenuineInput(ev("click"), el)).toBe(false);
  });

  it("in-page stylesheets pin host styles against page CSS", () => {
    expect(MENU_CSS).toContain(HOST_RESET_CSS);
    expect(PROMPT_CSS).toContain(HOST_RESET_CSS);
  });
});
