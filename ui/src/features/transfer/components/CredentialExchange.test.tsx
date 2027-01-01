import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, beforeAll, expect, it, vi } from "vitest";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { CredentialExchangeExport } from "./CredentialExchangeExport";
import { ImportPanel } from "./ImportPanel";

const exchange = vi.hoisted(() => ({
  pending: true,
  preview: vi.fn(),
  import: vi.fn(),
  send: vi.fn(),
}));

vi.mock("@/lib/platform", async (load) => ({
  ...(await load<typeof import("@/lib/platform")>()),
  usePlatform: () => "ios",
}));
vi.mock("@/lib/backend", async (load) => {
  const actual = await load<typeof import("@/lib/backend")>();
  const overrides: Partial<typeof actual.backend> = {
    credentialExchangeStatus: async () => exchange.pending,
    credentialExchangeReceive: async () => {
      exchange.pending = false;
      return { file_name: "", format: "cxf" };
    },
    importPreview: exchange.preview,
    importRunNew: exchange.import,
    credentialExchangeSend: exchange.send,
    itemList: async (filter) => [
      {
        id: "example-login",
        vault_id: filter.vault ?? "",
        kind: "login",
        title: "Example login",
        subtitle: null,
        has_url: true,
        has_passkey: true,
        tags: [],
        favorite: false,
        trashed: false,
        created: null,
        modified: null,
        last_used: null,
      },
    ],
  };
  return {
    ...actual,
    backend: new Proxy(actual.backend, {
      get: (target, key) => Reflect.get(overrides, key) ?? Reflect.get(target, key),
    }),
  };
});
afterEach(cleanup);
beforeAll(async () => {
  await backend.vaultCreate("correct horse battery");
});

function show(component: ReactNode) {
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>{component}</QueryClientProvider>
    </I18nProvider>,
  );
}

it("previews an incoming exchange before merging its passkey into an existing login", async () => {
  const vault = (await backend.vaultList())[0]?.id;
  expect(vault).toBeTruthy();
  exchange.preview.mockResolvedValue({
    total: 1,
    by_kind: [{ kind: "login", count: 1 }],
    trashed: 0,
    passkeys_to_add: 1,
    duplicates: [{ title: "Example", existing_id: "existing", identical: false }],
    warnings: [],
  });
  exchange.import.mockResolvedValue({
    added: 0,
    trashed: 0,
    skipped: 1,
    passkeys_added: 1,
    warnings: [],
  });
  show(<ImportPanel />);

  fireEvent.click(await screen.findByRole("button", { name: "Receive credentials" }));
  await screen.findByText("Credentials from another app");
  expect(exchange.import).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Preview" }));
  const confirm = await screen.findByRole("button", { name: "Import" });
  expect(exchange.preview).toHaveBeenCalledWith("cxf", null, vault);
  expect(exchange.import).not.toHaveBeenCalled();
  fireEvent.click(confirm);
  await screen.findByText(/1 passkey of them added/);
  expect(exchange.import).toHaveBeenCalledWith("cxf", null, vault);
});

it("requires a password and sends only the selected login through the native command", async () => {
  const vault = (await backend.vaultList())[0]?.id;
  expect(vault).toBeTruthy();
  exchange.send.mockResolvedValue({ passkeys: 1, warnings: [] });
  show(<CredentialExchangeExport />);
  const send = screen.getByRole("button", { name: "Choose destination…" });
  expect(send).toHaveProperty("disabled", true);
  const password = screen.getByLabelText("Master password");
  fireEvent.change(password, { target: { value: "test password" } });
  await waitFor(() => expect(send).toHaveProperty("disabled", false));
  fireEvent.click(screen.getByRole("combobox", { name: "Logins to send" }));
  const login = await screen.findByRole("option", { name: "Example login" });
  fireEvent.pointerDown(login);
  fireEvent.click(login, { detail: 1 });
  await waitFor(() => expect(screen.queryByRole("listbox")).toBeNull());
  fireEvent.click(send);
  await screen.findByText("Sent 1 passkey");
  expect(exchange.send).toHaveBeenCalledWith("test password", vault, "example-login");
  expect(password).toHaveProperty("value", "");
});
