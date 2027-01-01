import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { InviteForm } from "./InviteForm";

vi.mock("@/lib/backend", async (load) => ({
  ...(await load<typeof import("@/lib/backend")>()),
  backend: {
    syncStatus: vi.fn(),
    vaultDirectorySupported: vi.fn(),
    vaultDirectoryLookup: vi.fn(),
    vaultShare: vi.fn(),
    memberKeyCheck: vi.fn(),
  },
}));

const vault = "shared";
const email = "MiXeD+Tag@example.test";
const key = "rsmk1-directory-fixture";

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(backend.syncStatus).mockResolvedValue({
    vault_id: vault,
    server: "https://configured.example.test",
    folder: null,
    p2p: null,
    last_sync: null,
    last_error: null,
    device_errors: [],
    conflicts: [],
  });
});
afterEach(cleanup);

function showInvite() {
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <InviteForm vault={vault} />
      </QueryClientProvider>
    </I18nProvider>,
  );
}

it("keeps the member-key flow on device-only sync servers", async () => {
  vi.mocked(backend.vaultDirectorySupported).mockResolvedValue(false);
  showInvite();
  await waitFor(() => expect(backend.vaultDirectorySupported).toHaveBeenCalledWith(vault));
  expect(screen.queryByRole("button", { name: "Find member by email" })).toBeNull();
  expect(screen.getByLabelText("Member key")).toBeTruthy();
  expect(backend.vaultDirectoryLookup).not.toHaveBeenCalled();
});

it("looks up the exact address on request and requires comparison before sharing the candidate", async () => {
  vi.mocked(backend.vaultDirectorySupported).mockResolvedValue(true);
  vi.mocked(backend.vaultDirectoryLookup).mockResolvedValue({
    status: "found",
    member: { key, safety_number: "12345 67890 12345 67890 12345 67890" },
  });
  vi.mocked(backend.vaultShare).mockResolvedValue(null);
  showInvite();
  fireEvent.click(await screen.findByRole("button", { name: "Find member by email" }));
  fireEvent.change(screen.getByLabelText("Exact email address"), { target: { value: email } });
  expect(backend.vaultDirectoryLookup).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Look up member" }));
  const confirmation = await screen.findByRole("checkbox", { name: "The safety numbers match" });
  fireEvent.change(screen.getByLabelText("Master password"), {
    target: { value: "reauthentication" },
  });
  const invite = screen.getByRole<HTMLButtonElement>("button", { name: "Invite" });
  expect(invite.disabled).toBe(true);
  expect(backend.vaultShare).not.toHaveBeenCalled();
  fireEvent.click(confirmation);
  expect(invite.disabled).toBe(false);
  fireEvent.click(invite);
  await waitFor(() =>
    expect(backend.vaultShare).toHaveBeenCalledWith(vault, key, "editor", "reauthentication"),
  );
  expect(backend.vaultDirectoryLookup).toHaveBeenCalledExactlyOnceWith(vault, email);
});
