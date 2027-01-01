import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { backend } from "@/lib/backend";
import { createMockBackend } from "@/lib/mock/backend";
import { PERSONAL_VAULT_ID } from "@/lib/mock/state";
import { createQueryClient } from "@/lib/query-client";
import { RestoreBackup } from "./RestoreBackup";

vi.mock("@/lib/backend", async (original) => ({
  ...(await original<typeof import("@/lib/backend")>()),
  backend: { vaultRestore: vi.fn(), vaultRestoreStatus: vi.fn() },
}));

const password = "test password";

afterEach(() => {
  cleanup();
  vi.resetAllMocks();
});

async function openPicker() {
  const mock = createMockBackend();
  await mock.vaultCreate(password);
  vi.mocked(backend.vaultRestore).mockImplementation(mock.vaultRestore);
  vi.mocked(backend.vaultRestoreStatus).mockImplementation(mock.vaultRestoreStatus);
  const client = createQueryClient();
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <RestoreBackup />
      </QueryClientProvider>
    </I18nProvider>,
  );
  fireEvent.click(screen.getByRole("button", { name: "Restore from backup…" }));
  const confirm = () => {
    fireEvent.change(screen.getByLabelText("Master password"), { target: { value: password } });
    fireEvent.click(screen.getByRole("button", { name: "Choose backup…" }));
  };
  const refresh = () =>
    act(async () => {
      await client.invalidateQueries({ queryKey: ["sync"] });
    });
  return { mock, client, confirm, refresh };
}

it("warns before selecting a file and keeps the archive location and local edits visible", async () => {
  const { confirm, client } = await openPicker();
  const dialog = screen.getByRole("dialog").textContent;
  expect(dialog).toContain("independent backup");
  expect(dialog).toContain(".before-restore");
  expect(dialog).toContain("deletions");
  expect(dialog).toContain("never sent");
  expect(backend.vaultRestore).not.toHaveBeenCalled();
  confirm();
  const result = () => screen.getByRole("status").textContent;
  await waitFor(() => expect(result()).toContain("Local file restored"));
  expect(result()).toContain("vault.rspass.before-restore");
  expect(result()).toContain("unsent edits");
  expect(result()).toContain("No sync source");
  expect(client.getMutationCache().getAll()).toHaveLength(0);
});

it("waits for a paired Direct device and refreshes the same vault after contact", async () => {
  const { mock, confirm, refresh } = await openPicker();
  await mock.syncAttach([PERSONAL_VAULT_ID], { kind: "p2p", relay: null, mdns: false });
  confirm();
  const result = () => screen.getByRole("status").textContent;
  await waitFor(() => expect(result()).toContain("Waiting for a paired Direct device"));
  expect(backend.vaultRestoreStatus).toHaveBeenCalledWith(PERSONAL_VAULT_ID);
  expect(result()).not.toContain("No sync source");
  await mock.syncNow(PERSONAL_VAULT_ID);
  await refresh();
  await waitFor(() => expect(result()).toContain("history has been checked"));
  expect(result()).not.toContain("Waiting");
  expect(result()).toContain(".before-restore");
});

it("distinguishes a checked history from errors in other logs and a failed status read", async () => {
  const { mock, confirm, refresh } = await openPicker();
  await mock.syncAttach([PERSONAL_VAULT_ID], { kind: "folder" });
  confirm();
  const result = () => screen.getByRole("status").textContent;
  await waitFor(() => expect(result()).toContain("History check pending"));
  vi.mocked(backend.vaultRestoreStatus).mockResolvedValueOnce({
    phase: "checked",
    has_errors: true,
  });
  await refresh();
  await waitFor(() => expect(result()).toContain("Sync reported errors"));
  expect(result()).toContain("history has been checked");
  vi.mocked(backend.vaultRestoreStatus).mockRejectedValueOnce(new Error("offline"));
  await refresh();
  await waitFor(() => expect(result()).toContain("Could not check recovery"));
  expect(result()).not.toContain("history has been checked");
});
