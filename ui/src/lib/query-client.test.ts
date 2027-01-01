import { MutationObserver, onlineManager } from "@tanstack/react-query";
import { describe, expect, it, vi } from "vitest";
import { clearVaultCache, createQueryClient } from "./query-client";

it("reads vault status and sends a user lock immediately while offline", async () => {
  const client = createQueryClient();
  const lock = vi.fn().mockResolvedValue(null);
  const previous = onlineManager.isOnline();
  onlineManager.setOnline(false);
  try {
    const status = client.fetchQuery({ queryKey: ["vault", "status"], queryFn: () => "unlocked" });
    expect(client.getQueryState(["vault", "status"])?.fetchStatus).toBe("fetching");
    await expect(status).resolves.toBe("unlocked");
    const observer = new MutationObserver(client, { mutationFn: lock });
    const result = observer.mutate(undefined);
    expect(observer.getCurrentResult().isPaused).toBe(false);
    await result;
    expect(lock).toHaveBeenCalledOnce();
  } finally {
    client.clear();
    onlineManager.setOnline(previous);
  }
});

describe("clearVaultCache", () => {
  it("drops vault data but keeps the given key", async () => {
    const client = createQueryClient();
    client.setQueryData(["vault", "status"], "unlocked");
    client.setQueryData(["items", "detail", "1"], { title: "x" });
    await clearVaultCache(client, ["vault", "status"]);
    expect(client.getQueryData(["items", "detail", "1"])).toBeUndefined();
    expect(client.getQueryData(["vault", "status"])).toBe("unlocked");
  });
});
