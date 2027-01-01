import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { TooltipProvider } from "@/components/ui/tooltip";
import { BackendError, backend, type VaultsJoined } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { JoinSharedVaultForm } from "./JoinSharedVaultForm";

const device = vi.hoisted(() => ({ platform: "android" }));
vi.mock("@/lib/backend", async (load) => {
  const original = await load<typeof import("@/lib/backend")>();
  return {
    ...original,
    backend: {
      vaultCreate: original.backend.vaultCreate,
      vaultJoinSharedFolder: original.backend.vaultJoinSharedFolder,
      vaultJoinSharedServer: vi.fn(),
      syncIcloudSupported: original.backend.syncIcloudSupported,
    },
  };
});
vi.mock("@/lib/platform", async (load) => ({
  ...(await load<typeof import("@/lib/platform")>()),
  usePlatform: () => device.platform,
}));
afterEach(() => {
  cleanup();
  vi.resetAllMocks();
});

function renderJoin() {
  const client = createQueryClient();
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <TooltipProvider>
          <JoinSharedVaultForm direct={<p>member pairing</p>} />
        </TooltipProvider>
      </QueryClientProvider>
    </I18nProvider>,
  );
  return client;
}

it("joins a shared vault from Android's folder picker", async () => {
  device.platform = "android";
  await backend.vaultCreate("correct horse battery");
  renderJoin();
  expect(screen.getByRole("tab", { name: "Shared folder" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Choose shared folder…" }));
  expect((await screen.findByRole("status")).textContent).toContain("Joined");
});

it("offers member Direct joining without a shared-folder picker on iOS", async () => {
  device.platform = "ios";
  renderJoin();
  expect(screen.queryByRole("tab", { name: "Shared folder" })).toBeNull();
  fireEvent.click(await screen.findByRole("tab", { name: "Direct" }));
  expect(await screen.findByText("member pairing")).toBeTruthy();
  expect(screen.queryByText("iCloud")).toBeNull();
});

it("clears the private shared server address on rejection and when switching tabs", async () => {
  device.platform = "ios";
  const join = vi
    .mocked(backend.vaultJoinSharedServer)
    .mockRejectedValueOnce(new BackendError("invalid_server_url"));
  const client = renderJoin();
  const address = "https://sync.test/shared-marker/route";
  const vault = "0b6c1a52-3f0e-4a5e-9d0e-6f2b8c7d1e4a";
  const field = screen.getByLabelText<HTMLInputElement>("Sync server address");
  fireEvent.change(field, { target: { value: address } });
  fireEvent.change(screen.getByLabelText("Vault IDs, one per line"), { target: { value: vault } });
  const submit = screen.getByRole<HTMLButtonElement>("button", { name: "Join" });
  fireEvent.click(submit);
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(join).toHaveBeenCalledExactlyOnceWith(address, [vault]);
  expect(field.type).toBe("password");
  expect(field.value).toBe("");
  expect(client.getMutationCache().getAll()).toHaveLength(0);
  for (const { queryKey, state } of client.getQueryCache().getAll()) {
    expect(JSON.stringify([queryKey, state])).not.toContain("shared-marker");
  }
  expect(submit.disabled).toBe(true);

  fireEvent.change(field, { target: { value: address } });
  expect(field.getAttribute("value")).toBeNull();
  expect(field.autocomplete).toBe("off");
  fireEvent.click(screen.getByRole("button", { name: "Show" }));
  expect(field.type).toBe("text");
  fireEvent.blur(field);
  expect(field.type).toBe("password");
  fireEvent.click(screen.getByRole("tab", { name: "Direct" }));
  expect(await screen.findByText("member pairing")).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(field.value).toBe("");
  fireEvent.click(screen.getByRole("tab", { name: "Server" }));
  expect((await screen.findByLabelText<HTMLInputElement>("Sync server address")).value).toBe("");
});

it("refreshes vaults without carrying a pending server join into the next tab", async () => {
  device.platform = "ios";
  let finish: (result: VaultsJoined) => void = () => {};
  vi.mocked(backend.vaultJoinSharedServer).mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  const client = renderJoin();
  const refresh = vi.spyOn(client, "invalidateQueries");
  const field = screen.getByLabelText<HTMLInputElement>("Sync server address");
  fireEvent.change(field, { target: { value: "https://sync.test/pending-marker" } });
  fireEvent.change(screen.getByLabelText("Vault IDs, one per line"), {
    target: { value: "0b6c1a52-3f0e-4a5e-9d0e-6f2b8c7d1e4a" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Join" }));
  expect(field.value).toBe("");
  expect(field.disabled).toBe(true);
  expect(client.getMutationCache().getAll()).toHaveLength(0);
  fireEvent.click(screen.getByRole("tab", { name: "Direct" }));
  expect(await screen.findByText("member pairing")).toBeTruthy();
  await act(async () => finish({ joined: [], present: 1, failed: [], foreign: 0 }));
  expect(refresh).toHaveBeenCalledTimes(1);
  expect(screen.queryByRole("status")).toBeNull();
  fireEvent.click(screen.getByRole("tab", { name: "Server" }));
  expect((await screen.findByLabelText<HTMLInputElement>("Sync server address")).value).toBe("");
  expect(screen.queryByRole("status")).toBeNull();
});
