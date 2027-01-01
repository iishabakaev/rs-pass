import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { ServerAttachForm } from "./ServerAttachForm";

vi.mock("@/lib/backend", () => ({
  backend: {
    autofillInfo: async () => ({ platform: "android" }),
    syncManagedServer: vi.fn(),
  },
}));
afterEach(cleanup);

it("keeps the typed address until the user selects the managed server and connects separately", async () => {
  const managed = "https://sync.example/managed-prefix";
  const client = createQueryClient();
  vi.mocked(backend.syncManagedServer).mockResolvedValue(managed);
  const submit = vi.fn().mockResolvedValue(undefined);
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <ServerAttachForm disabled={false} pending={false} onSubmit={submit} />
      </QueryClientProvider>
    </I18nProvider>,
  );
  const input = screen.getByLabelText<HTMLInputElement>("Sync server address");
  fireEvent.change(input, { target: { value: "https://personal.example" } });
  const suggestion = await screen.findByRole("button", {
    name: "Use organization server https://sync.example/…",
  });
  expect(input.value).toBe("https://personal.example");
  expect(input.type).toBe("password");
  expect(JSON.stringify(client.getQueryData(["sync", "managedServer"]))).not.toContain(
    "managed-prefix",
  );
  fireEvent.click(suggestion);
  await waitFor(() => expect(input.value).toBe(managed));
  expect(submit).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Connect to server" }));
  await waitFor(() => expect(submit).toHaveBeenCalledExactlyOnceWith(managed, ""));
  expect(input.value).toBe("");
});
