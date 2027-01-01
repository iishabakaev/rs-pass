import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, expect, it, vi } from "vitest";
import { TooltipProvider } from "@/components/ui/tooltip";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { SyncSettings } from "./SyncSettings";

vi.mock("@/lib/platform", async (load) => ({
  ...(await load<typeof import("@/lib/platform")>()),
  usePlatform: () => "android",
}));

beforeAll(async () => {
  await backend.vaultCreate("correct horse battery");
});
afterEach(cleanup);

function renderSettings(client = createQueryClient()) {
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <TooltipProvider>
          <SyncSettings />
        </TooltipProvider>
      </QueryClientProvider>
    </I18nProvider>,
  );
}

it("attaches an Android folder and switches to a server after confirming detach", async () => {
  const client = createQueryClient();
  renderSettings(client);
  fireEvent.click(await screen.findByRole("button", { name: "Choose sync folder…" }));
  expect(await screen.findByText(/CloudDocs/)).toBeTruthy();

  fireEvent.click(screen.getByRole("button", { name: "Stop syncing…" }));
  fireEvent.click(await screen.findByRole("button", { name: "Stop syncing" }));
  fireEvent.click(await screen.findByRole("tab", { name: "Server" }));
  const address = await screen.findByLabelText("Sync server address");

  expect(address.getAttribute("type")).toBe("password");
  fireEvent.change(address, { target: { value: "http://sync.test/private-marker" } });
  fireEvent.click(screen.getByRole("button", { name: "Connect to server" }));
  expect(await screen.findByText(/https:\/\/ server address/)).toBeTruthy();
  const variables = client
    .getMutationCache()
    .getAll()
    .map(({ state }) => state.variables);
  expect(JSON.stringify(variables)).not.toContain("private-marker");

  fireEvent.change(address, { target: { value: "https://sync.test" } });
  fireEvent.click(screen.getByRole("button", { name: "Connect to server" }));
  expect(await screen.findByText("https://sync.test")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Copy vault ID of Personal" })).toBeTruthy();
});
it("adds a folder alongside a server and disconnects only the folder", async () => {
  renderSettings();
  fireEvent.click(await screen.findByRole("button", { name: "Add sync method…" }));
  expect(screen.queryByRole("tab", { name: "Server" })).toBeNull();
  fireEvent.click(await screen.findByRole("button", { name: "Choose sync folder…" }));
  expect(await screen.findByText(/CloudDocs/)).toBeTruthy();
  fireEvent.click(await screen.findByRole("button", { name: "Disconnect folder…" }));
  fireEvent.click(await screen.findByRole("button", { name: "Disconnect" }));
  await waitFor(() => expect(screen.queryByText(/CloudDocs/)).toBeNull());
  expect(await screen.findByText("https://sync.test")).toBeTruthy();
});

it("lists every vault and sets up the checked ones in one go", async () => {
  const work = (await backend.vaultAdd("Work")).id;
  const family = (await backend.vaultAdd("Family")).id;
  renderSettings();
  const vaults = await screen.findByRole("list", { name: "Vaults" });
  expect(vaults.textContent).toContain("Work");
  // The first test put the personal vault on a server: only Work and Family are offered.
  const all = await screen.findByRole("checkbox", { name: "Select all" });
  expect(all.getAttribute("aria-checked")).toBe("true");

  fireEvent.click(screen.getByRole("button", { name: "Set up sync for Family" }));
  expect(screen.getByRole("checkbox", { name: "Family" }).getAttribute("aria-checked")).toBe(
    "true",
  );
  expect(screen.getByRole("checkbox", { name: "Work" }).getAttribute("aria-checked")).toBe("false");
  expect(all.getAttribute("aria-checked")).toBe("mixed");
  expect(all.querySelector("svg.lucide-minus")).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: "Server" }));
  fireEvent.change(screen.getByLabelText("Sync server address"), {
    target: { value: "https://family.test" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Connect to server" }));
  await waitFor(() => expect(vaults.textContent).toContain("Server: https://family.test"));
  expect((await backend.syncStatus(family)).server).toBe("https://family.test");

  expect(await screen.findByRole("heading", { name: "Set up sync for Work" })).toBeTruthy();
  expect(screen.queryByRole("checkbox", { name: "Select all" })).toBeNull();
  fireEvent.change(screen.getByLabelText("Sync server address"), {
    target: { value: "https://sync.test" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Connect to server" }));
  await waitFor(() =>
    expect(vaults.textContent?.split("Server: https://sync.test")).toHaveLength(3),
  );
  expect((await backend.syncStatus(work)).server).toBe("https://sync.test");
  expect(screen.queryByRole("button", { name: "Connect to server" })).toBeNull();
});
