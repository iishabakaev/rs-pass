import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { TravelMode } from "./TravelMode";

const PASSWORD = "correct horse battery";

afterEach(cleanup);

async function renderTravel() {
  const vaults = await backend.vaultList();
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <TravelMode vaults={vaults} />
      </QueryClientProvider>
    </I18nProvider>,
  );
}

function confirm(password: string, label: string) {
  fireEvent.change(screen.getByLabelText("Master password"), { target: { value: password } });
  fireEvent.click(screen.getByRole("button", { name: label }));
}

it("requires confirmation, locks the app and recovers selected vaults", async () => {
  await backend.vaultCreate(PASSWORD);
  await renderTravel();
  const start = await screen.findByRole("button", { name: "Start travel mode" });
  expect(start.hasAttribute("disabled")).toBe(true);
  fireEvent.click(screen.getByRole("checkbox", { name: "Personal" }));
  fireEvent.click(start);
  confirm("wrong", "Hide selected vaults");
  expect(await screen.findByText("Wrong password or Secret Key.")).toBeTruthy();
  expect(await backend.vaultTravelActive()).toBe(false);
  confirm(PASSWORD, "Hide selected vaults");
  await waitFor(async () => expect(await backend.vaultStatus()).toBe("locked"));

  cleanup();
  await backend.vaultUnlock(PASSWORD, null);
  expect((await backend.vaultList()).map((vault) => vault.name)).toEqual([]);
  await renderTravel();
  fireEvent.click(await screen.findByRole("button", { name: "End travel mode" }));
  confirm(PASSWORD, "Restore access");
  await waitFor(async () => expect(await backend.vaultStatus()).toBe("locked"));
  await backend.vaultUnlock(PASSWORD, null);
  expect((await backend.vaultList()).map((vault) => vault.name)).toEqual(["Personal"]);
});
