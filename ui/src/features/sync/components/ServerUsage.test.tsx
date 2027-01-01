import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { TooltipProvider } from "@/components/ui/tooltip";
import { BackendError, backend, type SyncStatus, type SyncUsage } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { SyncAttachedPanel } from "./SyncAttachedPanel";

vi.mock("@/lib/backend", async (original) => ({
  ...(await original<typeof import("@/lib/backend")>()),
  backend: {
    syncUsage: vi.fn(),
    syncNow: vi.fn(),
    syncDevices: async () => [],
    vaultList: async () => [],
    p2pPeers: async () => [],
  },
}));

const SERVER = "https://sync.test";
const USAGE: SyncUsage = {
  stored_bytes: 1_000_000,
  quota_bytes: 10_000_000,
  device_count: 3,
  device_limit: 10,
};
const vault = "personal-vault";
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function status(overrides: Partial<SyncStatus> = {}): SyncStatus {
  return {
    vault_id: vault,
    server: SERVER,
    folder: null,
    p2p: null,
    last_sync: null,
    last_error: null,
    device_errors: [],
    conflicts: [],
    ...overrides,
  };
}

function renderPanel(initial = status()) {
  const client = createQueryClient();
  const panel = (value: SyncStatus) => (
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <TooltipProvider>
          <SyncAttachedPanel status={value} />
        </TooltipProvider>
      </QueryClientProvider>
    </I18nProvider>
  );
  const view = render(panel(initial));
  return { client, rerender: (value: SyncStatus) => view.rerender(panel(value)) };
}

it("loads independently, shows storage and device limits, and refreshes after sync invalidation", async () => {
  let resolve: (usage: SyncUsage) => void = () => {};
  const request = vi.spyOn(backend, "syncUsage").mockImplementationOnce(
    () =>
      new Promise((done) => {
        resolve = done;
      }),
  );
  const { client } = renderPanel();
  expect(screen.getByRole("status").textContent).toContain("Loading server usage");
  expect(screen.getByRole("button", { name: "Sync now" }).hasAttribute("disabled")).toBe(false);
  await waitFor(() => expect(request).toHaveBeenCalledWith(vault));
  await act(async () => resolve(USAGE));
  const region = screen.getByRole("region", { name: "Server usage" });
  expect(await within(region).findByText("1 MB of 10 MB")).toBeTruthy();
  expect(within(region).getByText("3 of 10")).toBeTruthy();

  request.mockResolvedValueOnce({ ...USAGE, device_count: 4 });
  await act(async () => {
    await client.invalidateQueries({ queryKey: ["sync"] });
  });
  expect(await within(region).findByText("4 of 10")).toBeTruthy();
});

it("keeps sync actions available when usage fails and retries only usage", async () => {
  const request = vi
    .spyOn(backend, "syncUsage")
    .mockRejectedValueOnce(new BackendError("server_unreachable"))
    .mockResolvedValueOnce(USAGE);
  const sync = vi.spyOn(backend, "syncNow");
  renderPanel();
  expect((await screen.findByRole("alert")).textContent).toContain("Could not load server usage.");
  expect(screen.getByRole("button", { name: "Sync now" }).hasAttribute("disabled")).toBe(false);
  expect(request).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("3 of 10")).toBeTruthy();
  expect(request).toHaveBeenCalledTimes(2);
  expect(sync).not.toHaveBeenCalled();
});

it("explains unsupported servers without affecting sync", async () => {
  vi.spyOn(backend, "syncUsage").mockResolvedValue(null);
  renderPanel();
  expect(await screen.findByText("This server does not report usage.")).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  expect(screen.getByRole("button", { name: "Sync now" }).hasAttribute("disabled")).toBe(false);
});

it("does not request server usage for folder or direct sync", () => {
  const request = vi.spyOn(backend, "syncUsage");
  const { rerender } = renderPanel(status({ server: null, folder: "/sync" }));
  expect(screen.queryByRole("region", { name: "Server usage" })).toBeNull();
  rerender(
    status({
      server: null,
      p2p: { id: "device", relay: null, mdns: false, can_pair_device: true },
    }),
  );
  expect(screen.queryByRole("region", { name: "Server usage" })).toBeNull();
  expect(request).not.toHaveBeenCalled();
});

it("keeps usage separate when switching vaults or server addresses", async () => {
  const request = vi
    .spyOn(backend, "syncUsage")
    .mockResolvedValueOnce(USAGE)
    .mockResolvedValueOnce({ ...USAGE, device_count: 5 })
    .mockResolvedValueOnce({ ...USAGE, device_count: 6 });
  const { rerender } = renderPanel();
  expect(await screen.findByText("3 of 10")).toBeTruthy();
  rerender(status({ vault_id: "another-vault" }));
  expect(await screen.findByText("5 of 10")).toBeTruthy();
  expect(request).toHaveBeenLastCalledWith("another-vault");
  rerender(status({ server: "https://another.test" }));
  expect(await screen.findByText("6 of 10")).toBeTruthy();
  expect(request).toHaveBeenLastCalledWith(vault);
});
