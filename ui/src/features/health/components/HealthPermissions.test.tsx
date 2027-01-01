import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, expect, it, vi } from "vitest";
import { BackendError, backend, type ItemSummary, type VaultSummary } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { vaultKeys } from "@/lib/vaults";
import { DismissedList } from "./DismissedList";
import { FindingList } from "./FindingList";

vi.mock("@tanstack/react-router", () => ({
  Link: ({ children }: { children: ReactNode }) => children,
}));
vi.mock("@/lib/backend", async (load) => ({
  ...(await load<typeof import("@/lib/backend")>()),
  backend: { vaultList: vi.fn(), healthDismiss: vi.fn(), healthRestore: vi.fn() },
}));
afterEach(cleanup);

function item(vault: VaultSummary): ItemSummary {
  return {
    id: `login-${vault.id}`,
    vault_id: vault.id,
    title: vault.name,
    kind: "login",
    subtitle: null,
    tags: [],
    has_url: false,
    favorite: false,
    trashed: false,
    created: null,
    modified: null,
    last_used: null,
  };
}

it("keeps read-only findings visible and reports a failed restore in a writable vault", async () => {
  const owner: VaultSummary = {
    id: "own",
    name: "Own",
    personal: true,
    items: 1,
    role: "owner",
    shared: false,
    can_leave: false,
    archived: false,
    suggest_while_locked: true,
    can_recreate: false,
  };
  const vaults: VaultSummary[] = [
    owner,
    { ...owner, id: "team", name: "Team", role: "viewer", personal: false, shared: true },
    { ...owner, id: "old", name: "Old", personal: false, archived: true },
  ];
  const items = vaults.map(item);
  const client = createQueryClient();
  client.setQueryData(vaultKeys.list, vaults);
  vi.mocked(backend.vaultList).mockResolvedValue(vaults);
  vi.mocked(backend.healthRestore).mockRejectedValue(new BackendError("locked"));
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <FindingList
          title="Weak"
          description=""
          finding="weak"
          findings={items.map((item) => ({ item }))}
        />
        <DismissedList dismissed={items.map((item) => ({ item, finding: "old" }))} />
      </QueryClientProvider>
    </I18nProvider>,
  );
  fireEvent.click(screen.getByRole("button", { name: "Restore dismissed (3)" }));
  for (const action of ["Dismiss", "Restore"]) {
    for (const name of ["Team", "Old"]) {
      const button = screen.getByRole<HTMLButtonElement>("button", {
        name: `${action} for ${name}`,
      });
      expect(button.disabled).toBe(true);
      fireEvent.click(button);
    }
    expect(
      screen.getByRole<HTMLButtonElement>("button", { name: `${action} for Own` }).disabled,
    ).toBe(false);
  }
  expect(backend.healthDismiss).not.toHaveBeenCalled();
  expect(backend.healthRestore).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Restore for Own" }));
  await waitFor(() => expect(screen.getByRole("alert")).toBeTruthy());
  expect(backend.healthRestore).toHaveBeenCalledExactlyOnceWith("login-own", "old");
});
