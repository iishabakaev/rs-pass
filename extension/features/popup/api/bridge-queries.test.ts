import { MutationObserver, onlineManager, QueryObserver } from "@tanstack/react-query";
import { afterEach, expect, it, vi } from "vitest";
import { BridgeError } from "@/lib/bridge/native-client";
import { createPopupQueryClient, statusKey } from "./bridge-queries";

vi.mock("@/lib/bridge/call", () => ({ callBridge: vi.fn() }));

afterEach(() => vi.useRealTimers());

it("connects to the desktop and sends an explicit copy while offline", async () => {
  const client = createPopupQueryClient();
  const copy = vi.fn().mockResolvedValue(null);
  const previous = onlineManager.isOnline();
  onlineManager.setOnline(false);
  try {
    const status = client.fetchQuery({ queryKey: statusKey, queryFn: () => ({ paired: true }) });
    expect(client.getQueryState(statusKey)?.fetchStatus).toBe("fetching");
    await expect(status).resolves.toEqual({ paired: true });
    const observer = new MutationObserver(client, { mutationFn: copy });
    const result = observer.mutate(undefined);
    expect(observer.getCurrentResult().isPaused).toBe(false);
    await result;
    expect(copy).toHaveBeenCalledOnce();
  } finally {
    client.clear();
    onlineManager.setOnline(previous);
  }
});

it.each(["host_missing", "desktop_not_running", "locked", "not_paired"] as const)(
  "keeps a failed status visible without retrying itself: %s",
  async (code) => {
    vi.useFakeTimers();
    const client = createPopupQueryClient();
    const error = new BridgeError(code);
    const request = vi.fn().mockRejectedValueOnce(error).mockResolvedValue("connected");
    const observer = new QueryObserver(client, {
      queryKey: statusKey,
      queryFn: request,
      retry: false,
    });
    const unsubscribe = observer.subscribe(() => {});
    try {
      await vi.advanceTimersByTimeAsync(100);
      expect(request).toHaveBeenCalledTimes(1);
      expect(observer.getCurrentResult().error).toBe(error);

      await observer.refetch();
      expect(request).toHaveBeenCalledTimes(2);
      expect(observer.getCurrentResult().data).toBe("connected");
    } finally {
      unsubscribe();
      client.clear();
    }
  },
);

it("refreshes status once after another request detects a disconnected desktop", async () => {
  vi.useFakeTimers();
  const client = createPopupQueryClient();
  const status = vi
    .fn()
    .mockResolvedValueOnce("connected")
    .mockRejectedValueOnce(new BridgeError("host_missing"))
    .mockResolvedValue("connected");
  const observer = new QueryObserver(client, {
    queryKey: statusKey,
    queryFn: status,
    retry: false,
  });
  const unsubscribe = observer.subscribe(() => {});
  try {
    await vi.advanceTimersByTimeAsync(100);
    await expect(
      client.fetchQuery({
        queryKey: ["items"],
        queryFn: () => Promise.reject(new BridgeError("desktop_not_running")),
        retry: false,
      }),
    ).rejects.toMatchObject({ code: "desktop_not_running" });
    await vi.advanceTimersByTimeAsync(100);
    expect(status).toHaveBeenCalledTimes(2);
    expect(observer.getCurrentResult().error).toMatchObject({ code: "host_missing" });
  } finally {
    unsubscribe();
    client.clear();
  }
});
