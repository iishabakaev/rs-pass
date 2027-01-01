import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { REVEAL_MS, useReveal, useTimedReveal } from "./useReveal";

vi.mock("@/lib/backend", async (load) => ({
  ...(await load<typeof import("@/lib/backend")>()),
  backend: { itemReveal: vi.fn(async () => "s3cret") },
}));

describe("useReveal", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("moves the item into Recently used without listing items again", async () => {
    const client = new QueryClient();
    const key = ["items", "list", {}];
    client.setQueryData(key, [
      { id: "id", vault_id: "work", last_used: null },
      { id: "id", vault_id: "personal", last_used: null },
    ]);
    const invalidate = vi.spyOn(client, "invalidateQueries");
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    );
    const { result } = renderHook(() => useReveal("work:id", "password"), { wrapper });
    await act(() => result.current.reveal());
    const [item, other] = client.getQueryData<{ last_used: number | null }[]>(key) ?? [];
    expect(item?.last_used).toEqual(expect.any(Number));
    expect(other?.last_used).toBeNull();
    expect(invalidate).not.toHaveBeenCalled();
  });

  async function revealed() {
    const client = new QueryClient();
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    );
    const hook = renderHook(() => useReveal("id", "password"), { wrapper });
    await act(() => hook.result.current.reveal());
    expect(hook.result.current.value).toBe("s3cret");
    return hook;
  }

  it("hides after the reveal window", async () => {
    const { result } = await revealed();
    act(() => vi.advanceTimersByTime(REVEAL_MS));
    expect(result.current.value).toBeNull();
  });

  it("hides when the window loses focus", async () => {
    const { result } = await revealed();
    act(() => window.dispatchEvent(new Event("blur")));
    expect(result.current.value).toBeNull();
  });

  it("discards a QR that finishes loading after the window loses focus", async () => {
    const client = new QueryClient();
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    );
    let finish: (value: string) => void = () => {
      throw new Error("read never started");
    };
    const read = () =>
      new Promise<string>((resolve) => {
        finish = resolve;
      });
    const { result } = renderHook(() => useTimedReveal("wifi", read), { wrapper });
    let request: Promise<void> | undefined;
    act(() => {
      request = result.current.reveal();
    });
    act(() => window.dispatchEvent(new Event("blur")));
    await act(async () => {
      finish("data:image/svg+xml;base64,fixture");
      await request;
    });
    expect(result.current.value).toBeNull();
    expect(result.current.pending).toBe(false);
  });
});
