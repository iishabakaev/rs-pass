import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeAll, expect, it, vi } from "vitest";
import { TooltipProvider } from "@/components/ui/tooltip";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { JoinOwnVaultsForm } from "./JoinOwnVaultsForm";

vi.mock("@/lib/backend", async (load) => {
  const original = await load<typeof import("@/lib/backend")>();
  return {
    ...original,
    backend: {
      vaultCreate: original.backend.vaultCreate,
      vaultJoinSharedServer: vi.fn(original.backend.vaultJoinSharedServer),
      vaultJoinSharedFolder: vi.fn(original.backend.vaultJoinSharedFolder),
      vaultJoinSharedIcloud: vi.fn(original.backend.vaultJoinSharedIcloud),
      syncIcloudSupported: async () => true,
      autofillInfo: original.backend.autofillInfo,
    },
  };
});

const WORK = "0f0e0d0c-0b0a-4908-8706-050403020100";
const FAMILY = "1f1e1d1c-1b1a-4918-9716-151413121110";

beforeAll(async () => {
  await backend.vaultCreate("correct horse battery");
});
afterEach(cleanup);

function renderJoin() {
  const client = createQueryClient();
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <TooltipProvider>
          <JoinOwnVaultsForm direct={<p>pairing</p>} />
        </TooltipProvider>
      </QueryClientProvider>
    </I18nProvider>,
  );
  return client;
}

it("joins several vaults without caching the server path, then reports them as present", async () => {
  const server = "https://sync.test/tenant/own-marker";
  const client = renderJoin();
  expect(screen.queryByRole("status")).toBeNull();
  expect(screen.getByRole("tab", { name: "Folder" })).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: "Server" }));
  const field = await screen.findByLabelText<HTMLInputElement>("Sync server address");
  fireEvent.change(field, { target: { value: server } });
  const ids = screen.getByLabelText("Vault IDs, one per line");
  fireEvent.change(ids, { target: { value: `${WORK}\n${FAMILY}, ${WORK}` } });
  fireEvent.click(screen.getByRole("button", { name: "Join" }));
  expect((await screen.findByText(/^Joined /)).textContent).toBe(
    `Joined Vault ${WORK.slice(0, 8)}, Vault ${FAMILY.slice(0, 8)}`,
  );

  expect(backend.vaultJoinSharedServer).toHaveBeenCalledExactlyOnceWith(server, [
    WORK,
    FAMILY,
    WORK,
  ]);
  expect(field.type).toBe("password");
  expect(field.value).toBe("");
  expect(client.getMutationCache().getAll()).toHaveLength(0);
  for (const { queryKey, state } of client.getQueryCache().getAll()) {
    expect(JSON.stringify([queryKey, state])).not.toContain("own-marker");
  }
  expect(screen.getAllByRole("status")).toHaveLength(1);
  fireEvent.change(field, { target: { value: server } });
  fireEvent.click(screen.getByRole("button", { name: "Join" }));
  expect(await screen.findByText("Every vault there is already on this device.")).toBeTruthy();

  fireEvent.click(screen.getByRole("tab", { name: "Direct" }));
  expect(await screen.findByText("pairing")).toBeTruthy();
  expect(screen.queryByRole("status")).toBeNull();
});

it.each([
  ["Choose sync folder…", "vaultJoinSharedFolder"],
  ["Use iCloud Drive", "vaultJoinSharedIcloud"],
] as const)("joins own vaults with %s", async (name, action) => {
  renderJoin();
  fireEvent.click(await screen.findByRole("button", { name }));
  expect((await screen.findByRole("status")).textContent).toContain("Joined");
  expect(backend[action]).toHaveBeenCalledTimes(1);
});
