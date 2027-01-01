import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { RekeyDialog } from "./RekeyDialog";

vi.mock("@/lib/backend", async (original) => {
  const actual = await original<typeof import("@/lib/backend")>();
  return {
    ...actual,
    backend: {
      vaultCreate: actual.backend.vaultCreate,
      accountEmergencyKit: actual.backend.accountEmergencyKit,
      accountRekeyPrepare: vi.fn(actual.backend.accountRekeyPrepare),
      accountRekey: vi.fn(actual.backend.accountRekey),
    },
  };
});

afterEach(cleanup);
afterEach(() => vi.restoreAllMocks());

const password = "fixture password";

function dialog() {
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <RekeyDialog
          renderKit={(_, done) => (
            <button type="button" onClick={done}>
              Saved
            </button>
          )}
        />
      </QueryClientProvider>
    </I18nProvider>,
  );
}

async function click(name: string) {
  fireEvent.click(await screen.findByRole("button", { name }));
}

async function enter(label: string, value: string) {
  fireEvent.change(await screen.findByLabelText(label), { target: { value } });
}

it("does not apply before saving and re-entering the proposed key", async () => {
  await backend.vaultCreate(password);
  const old = await backend.accountEmergencyKit(password);
  const prepare = vi.mocked(backend.accountRekeyPrepare);
  const apply = vi.mocked(backend.accountRekey);
  dialog();
  await click("Change Secret Key…");
  await enter("Master password", password);
  await click("Prepare Emergency Kit");
  await click("Cancel");
  expect(apply).not.toHaveBeenCalled();
  expect((await backend.accountEmergencyKit(password)).secret_key === old.secret_key).toBe(true);
  await click("Change Secret Key…");
  await enter("Master password", password);
  await click("Prepare Emergency Kit");
  await click("Saved");
  expect(apply).not.toHaveBeenCalled();
  const saved = await prepare.mock.results.at(-1)?.value;
  if (!saved) throw new Error("Missing proposal");
  await enter("Master password", password);
  await enter("New Secret Key from the saved kit", saved.secret_key);
  await click("Confirm key change");
  expect(await screen.findByText(/Use the new Emergency Kit for these files/)).toBeTruthy();
  expect(apply).toHaveBeenCalledTimes(1);
  expect((await backend.accountEmergencyKit(password)).secret_key === saved.secret_key).toBe(true);
});

it("separates the old files from new files with storage, rotation and sync warnings", async () => {
  const error = { code: "internal" as const, diagnostic: "DESK-ACCOUNT-IO-DENIED" };
  const apply = vi.mocked(backend.accountRekey).mockResolvedValueOnce({
    kit: { account_id: "work", secret_key: "fixture-new", created: null },
    switched: [
      {
        vault_id: "work",
        name: "Work",
        key_store_error: error,
        rotation_error: error,
        sync_errors: [{ code: "sync_failed", diagnostic: "DESK-ACCOUNT-PROTO-FORMAT" }],
      },
    ],
    not_rekeyed: [{ vault_id: "personal", name: "Personal", stage: "unconfirmed", error }],
    reopen_error: error,
  });
  dialog();
  await click("Change Secret Key…");
  await click("Resume key change");
  await enter("Master password", password);
  await enter("Old Secret Key", "fixture-old");
  await enter("New Secret Key from the saved kit", "fixture-new");
  await click("Confirm key change");
  await waitFor(() => expect(apply).toHaveBeenCalledWith(password, "fixture-new", "fixture-old"));
  expect(await screen.findByText(/Keep both Emergency Kits. These files/)).toBeTruthy();
  expect(screen.getByText("Personal").closest("li")?.textContent).toContain(
    "Publication unconfirmed",
  );
  const work = screen.getByText("Work").closest("li")?.textContent;
  expect(work).toContain("could not save the key");
  expect(work).toContain("Rotation incomplete");
  expect(work).toContain("Sync again with the new key");
  expect(work).toContain("DESK-ACCOUNT-PROTO-FORMAT");
  expect(screen.getByText(/Personal could not reopen/)).toBeTruthy();
  expect(screen.queryByText("fixture-new")).toBeNull();
});
