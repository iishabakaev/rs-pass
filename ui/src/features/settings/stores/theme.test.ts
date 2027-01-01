import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

type Listener = () => void;

function stubSystemDark(initial: boolean) {
  const listeners = new Set<Listener>();
  const query = {
    matches: initial,
    addEventListener: (_: string, l: Listener) => listeners.add(l),
    removeEventListener: (_: string, l: Listener) => listeners.delete(l),
  };
  vi.stubGlobal("matchMedia", () => query);
  return (dark: boolean) => {
    query.matches = dark;
    for (const l of listeners) l();
  };
}

const isDark = () => document.documentElement.classList.contains("dark");

async function load() {
  vi.resetModules();
  return import("./theme");
}

describe("theme", () => {
  let stop: (() => void) | undefined;

  beforeEach(() => localStorage.clear());
  afterEach(() => {
    stop?.();
    vi.unstubAllGlobals();
    document.documentElement.classList.remove("dark");
  });

  it("follows the system preference by default", async () => {
    const setSystemDark = stubSystemDark(true);
    const { initTheme } = await load();
    stop = initTheme();
    expect(isDark()).toBe(true);
    setSystemDark(false);
    expect(isDark()).toBe(false);
  });

  it("applies and persists an explicit choice", async () => {
    const setSystemDark = stubSystemDark(false);
    const { initTheme, useTheme } = await load();
    stop = initTheme();
    const { result } = renderHook(() => useTheme());
    act(() => result.current.setTheme("dark"));
    expect(result.current.theme).toBe("dark");
    expect(isDark()).toBe(true);
    act(() => result.current.setTheme("light"));
    expect(isDark()).toBe(false);
    expect(localStorage.getItem("rs-pass.theme")).toBe("light");
    setSystemDark(true);
    expect(isDark()).toBe(false);
  });

  it("restores the stored choice", async () => {
    stubSystemDark(true);
    localStorage.setItem("rs-pass.theme", "light");
    const { initTheme } = await load();
    stop = initTheme();
    expect(isDark()).toBe(false);
  });
});
