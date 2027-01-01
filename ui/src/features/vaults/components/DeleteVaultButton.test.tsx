import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, expect, it } from "vitest";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { DeleteVaultButton } from "./DeleteVaultButton";

const PASSWORD = "correct horse battery";
let work: string;

beforeAll(async () => {
  await backend.vaultCreate(PASSWORD);
  work = (await backend.vaultAdd("Work")).id;
});
afterEach(cleanup);

const names = async () => (await backend.vaultList()).map((v) => v.name);

function confirmWith(password: string) {
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <DeleteVaultButton id={work} name="Work" />
      </QueryClientProvider>
    </I18nProvider>,
  );
  fireEvent.click(screen.getByRole("button", { name: "Delete Work from this device" }));
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  fireEvent.change(screen.getByLabelText("Master password"), { target: { value: password } });
  fireEvent.click(screen.getByRole("button", { name: "Delete from this device" }));
}

it("warns, then deletes only with the master password", async () => {
  confirmWith("wrong");
  expect(await screen.findByText("Wrong password or Secret Key.")).toBeTruthy();
  expect(await names()).toContain("Work");
  cleanup();

  confirmWith(PASSWORD);
  await waitFor(async () => expect(await names()).not.toContain("Work"));
  expect(await names()).toHaveLength(1);
});
