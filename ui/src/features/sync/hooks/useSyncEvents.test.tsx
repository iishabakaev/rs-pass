import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { toast } from "sonner";
import { describe, expect, it, vi } from "vitest";
import type { Backend, BackendErrorCode } from "@/lib/backend";
import { useSyncEvents } from "./useSyncEvents";

const events = vi.hoisted(() => ({
  emit: undefined as undefined | Parameters<Backend["onSyncUpdated"]>[0],
}));

vi.mock("@/lib/backend", async (original) => ({
  ...(await original<typeof import("@/lib/backend")>()),
  backend: {
    onSyncUpdated: async (listener: Parameters<Backend["onSyncUpdated"]>[0]) => {
      events.emit = listener;
      return () => {};
    },
  },
}));

const KEYS = [
  ["items", "list", {}],
  ["vaults"],
  ["sync", "status"],
  ["item-icon", "batch", ["a"]],
  ["item-icon", "id", "a"],
  ["settings"],
];

async function syncedWith(
  changed: boolean,
  error: Parameters<NonNullable<typeof events.emit>>[0] = null,
  onError?: (code: BackendErrorCode) => void,
  warning: Parameters<NonNullable<typeof events.emit>>[2] = null,
) {
  const client = new QueryClient();
  for (const key of KEYS) client.setQueryData(key, {});
  const wrapper = ({ children }: { children: ReactNode }) => (
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    </I18nProvider>
  );
  renderHook(() => useSyncEvents(onError), { wrapper });
  await waitFor(() => expect(events.emit).toBeDefined());
  events.emit?.(error, changed, warning);
  return KEYS.filter((queryKey) => client.getQueryState(queryKey)?.isInvalidated).map((k) =>
    k.join("/"),
  );
}

describe("useSyncEvents", () => {
  it("a refused device log warns without reporting a failed round or rekey action", async () => {
    const warning = vi.spyOn(toast, "warning").mockImplementation(() => "toast");
    const error = vi.spyOn(toast, "error").mockImplementation(() => "toast");
    const onError = vi.fn();
    await syncedWith(false, null, onError, {
      code: "sync_failed",
      diagnostic: "DESK-SYNC-PROTO-SIGNATURE",
    });
    expect(warning).toHaveBeenCalledWith(expect.any(String), {
      description: "DESK-SYNC-PROTO-SIGNATURE",
    });
    expect(error).not.toHaveBeenCalled();
    expect(onError).not.toHaveBeenCalled();
    warning.mockRestore();
    error.mockRestore();
  });
  it("changed items refetch item views, never site icons or settings", async () => {
    expect(await syncedWith(true)).toEqual(["items/list/[object Object]", "vaults", "sync/status"]);
  });

  it("a round without changes refetches only the sync status", async () => {
    expect(await syncedWith(false)).toEqual(["sync/status"]);
  });

  it("a background failure shows its diagnostic and preserves the rekey action", async () => {
    const notice = vi.spyOn(toast, "error").mockImplementation(() => "toast");
    const onError = vi.fn();
    await syncedWith(true, { code: "rekeyed", diagnostic: "DESK-SYNC-VAULT-REKEYED" }, onError);
    expect(notice).toHaveBeenCalledWith(expect.any(String), {
      description: "DESK-SYNC-VAULT-REKEYED",
    });
    expect(onError).toHaveBeenCalledWith("rekeyed");
    notice.mockRestore();
  });
});
