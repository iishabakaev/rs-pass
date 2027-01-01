import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { useRekeyedStore } from "../stores/rekeyed";
import { RekeyedBanner } from "./RekeyedBanner";

vi.mock("@/lib/backend", async (original) => {
  const actual = await original<typeof import("@/lib/backend")>();
  return {
    ...actual,
    backend: {
      vaultCreate: actual.backend.vaultCreate,
      accountRekeyPrepare: actual.backend.accountRekeyPrepare,
      accountRekey: actual.backend.accountRekey,
      accountRejoin: vi.fn(actual.backend.accountRejoin),
    },
  };
});

const PASSWORD = "correct horse battery";
afterEach(cleanup);
afterEach(() => vi.restoreAllMocks());

it("asks to join again after a rekey elsewhere and hides once joined", async () => {
  await backend.vaultCreate(PASSWORD);
  const kit = await backend.accountRekeyPrepare(PASSWORD);
  await backend.accountRekey(PASSWORD, kit.secret_key, null);
  useRekeyedStore.getState().setRekeyed(true);
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <RekeyedBanner />
      </QueryClientProvider>
    </I18nProvider>,
  );
  expect(screen.getByRole("alert").textContent).toMatch(/Secret Key was changed/);
  fireEvent.click(screen.getByRole("button", { name: "Join again…" }));
  fireEvent.change(await screen.findByLabelText("Master password"), {
    target: { value: PASSWORD },
  });
  fireEvent.change(screen.getByLabelText("New Secret Key"), {
    target: { value: "RP1-AAAAA-AAAAA-AAAAA-AAAAA-AAAAAA" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Join again" }));
  expect(await screen.findByText(/Wrong password or Secret Key/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Master password"), { target: { value: PASSWORD } });
  fireEvent.change(screen.getByLabelText("New Secret Key"), {
    target: { value: kit.secret_key },
  });
  fireEvent.click(screen.getByRole("button", { name: "Join again" }));
  await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
});

it("keeps a failure-only rejoin summary open with the vault and diagnostic code", async () => {
  vi.spyOn(backend, "accountRejoin").mockResolvedValue({
    waiting: [],
    rescued: [],
    failed: [
      {
        name: "Local work",
        vault_id: "work",
        error: { code: "internal", diagnostic: "DESK-ACCOUNT-IO-EXISTS" },
      },
      {
        name: "Direct",
        vault_id: "direct",
        error: { code: "not_synced", diagnostic: null },
      },
    ],
  });
  useRekeyedStore.getState().setRekeyed(true);
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <RekeyedBanner />
      </QueryClientProvider>
    </I18nProvider>,
  );
  fireEvent.click(screen.getByRole("button", { name: "Join again…" }));
  fireEvent.change(await screen.findByLabelText("Master password"), {
    target: { value: PASSWORD },
  });
  fireEvent.change(screen.getByLabelText("New Secret Key"), {
    target: { value: "RP1-AAAAA-AAAAA-AAAAA-AAAAA-AAAAAA" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Join again" }));
  expect(await screen.findByText("DESK-ACCOUNT-IO-EXISTS")).toBeTruthy();
  expect(screen.getByText("Local work")).toBeTruthy();
  expect(screen.getByText(/Direct-only vault kept in place/)).toBeTruthy();
  expect(screen.getByText(/Keep their old files and Emergency Kit/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Done" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(useRekeyedStore.getState().rekeyed).toBe(false);
});
