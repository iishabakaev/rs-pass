import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { beforeAll, expect, it } from "vitest";
import { TooltipProvider } from "@/components/ui/tooltip";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { AddDeviceDialog } from "./AddDeviceDialog";

let personal = "";
let work = "";

beforeAll(async () => {
  await backend.vaultCreate("correct horse battery");
  personal = (await backend.vaultList())[0]?.id ?? "";
  work = (await backend.vaultAdd("Work")).id;
  await backend.vaultAdd("Family");
  const second = (await backend.vaultAdd("Second Direct")).id;
  for (const name of ["Office", "Team"]) {
    const vault = (await backend.vaultAdd(name)).id;
    await backend.syncAttach([vault], {
      kind: "server",
      url: `https://relay.test/sync/private-route-${name}`,
      registration_token: null,
    });
  }
  await backend.syncAttach([personal], {
    kind: "server",
    url: "https://sync.test",
    registration_token: null,
  });
  await backend.syncAttach([work, second], { kind: "p2p", relay: null, mdns: false });
});

it("tells the new device where every vault syncs, and which ones it cannot get yet", async () => {
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <TooltipProvider>
          <AddDeviceDialog />
        </TooltipProvider>
      </QueryClientProvider>
    </I18nProvider>,
  );
  fireEvent.click(screen.getByRole("button", { name: "Add a device…" }));
  const dialog = await screen.findByRole("dialog", { name: "Add a device" });
  expect(await within(dialog).findByText("https://sync.test")).toBeTruthy();
  expect(within(dialog).getByText(personal)).toBeTruthy();
  expect(dialog.innerHTML).not.toContain("private-route");
  expect(within(dialog).getAllByText("https://relay.test/…")).toHaveLength(2);
  expect(
    within(dialog).queryByRole("button", { name: /Copy server address https:\/\/relay/ }),
  ).toBeNull();
  const direct = within(dialog).getByRole("list", { name: "Vaults that sync directly" });
  expect(within(dialog).getByRole("button", { name: "Pair all my Direct vaults…" })).toBeTruthy();
  expect(within(direct).getByRole("button", { name: "Pairing offer for Work" })).toBeTruthy();
  expect(within(dialog).getByText(/cannot get them yet: Family\./)).toBeTruthy();
});
