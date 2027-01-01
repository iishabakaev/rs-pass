import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ItemIcon } from "@/lib/backend";
import { useItemIcons, useItemIconUrl } from "./icons";

const mocks = vi.hoisted(() => ({
  favicons: true,
  /** Ids the desktop is still fetching. */
  busy: new Set<string>(),
  itemIcons: vi.fn(),
}));

vi.mock("@/lib/backend", () => ({
  backend: {
    settingsGet: async () => ({ favicons_enabled: mocks.favicons }),
    itemIcons: mocks.itemIcons,
  },
}));

const ICON = "data:image/gif;base64,R0lGOD";
const ids = Array.from({ length: 40 }, (_, i) => `id-${i}`);

function render(shown: readonly string[]) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  );
  return renderHook(
    () => {
      useItemIcons(shown);
      return useItemIconUrl(shown[0] ?? "");
    },
    { wrapper },
  );
}

/** Lets timers and the query's promises run. */
const advance = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

describe("useItemIcons", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    mocks.favicons = true;
    mocks.busy = new Set();
    mocks.itemIcons.mockReset();
    mocks.itemIcons.mockImplementation(
      async (asked: string[]): Promise<ItemIcon[]> =>
        asked.map((id) => ({
          id,
          url: mocks.busy.has(id) ? null : ICON,
          pending: mocks.busy.has(id),
        })),
    );
  });
  afterEach(() => vi.useRealTimers());

  it("asks nothing while website icons are off", async () => {
    mocks.favicons = false;
    render(ids);
    await advance(10_000);
    expect(mocks.itemIcons).not.toHaveBeenCalled();
  });

  it("asks for a page of rows in one call and stops once all are answered", async () => {
    const { result } = render(ids);
    await advance(10);
    expect(mocks.itemIcons).toHaveBeenCalledTimes(1);
    expect(mocks.itemIcons).toHaveBeenCalledWith(ids);
    expect(result.current).toBe(ICON);
    await advance(10_000);
    expect(mocks.itemIcons).toHaveBeenCalledTimes(1);
  });

  it("re-asks only for pending rows, at most every 1.5 s, backing off to 5 s", async () => {
    mocks.busy = new Set(ids.slice(10));
    render(ids);
    await advance(0);
    expect(mocks.itemIcons).toHaveBeenCalledTimes(1);
    await advance(1499);
    expect(mocks.itemIcons).toHaveBeenCalledTimes(1);
    await advance(1);
    expect(mocks.itemIcons).toHaveBeenCalledTimes(2);
    expect(mocks.itemIcons).toHaveBeenLastCalledWith(ids.slice(10));
    await advance(30_000);
    // 1.5, 2.25, 3.375, then every 5 s.
    const calls = mocks.itemIcons.mock.calls.length;
    expect(calls).toBeGreaterThanOrEqual(7);
    expect(calls).toBeLessThanOrEqual(9);
    mocks.busy = new Set();
    await advance(5000);
    const done = mocks.itemIcons.mock.calls.length;
    await advance(20_000);
    expect(mocks.itemIcons).toHaveBeenCalledTimes(done);
  });
});
