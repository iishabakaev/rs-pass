import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { type QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, waitFor, within } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, expect, it, vi } from "vitest";
import { TooltipProvider } from "@/components/ui/tooltip";
import { vaultStatusQuery } from "@/features/vault/api/status";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { RootLayout } from "./RootLayout";

let quick: QueryClient;
vi.mock("@/lib/backend", async (original) => {
  const api = await original<typeof import("@/lib/backend")>();
  return {
    ...api,
    backend: Object.assign(Object.create(api.backend), {
      onQuickShown: vi.fn(api.backend.onQuickShown),
      onQuickHidden: vi.fn(api.backend.onQuickHidden),
    }),
  };
});
vi.mock("@tanstack/react-router", async (original) => ({
  ...(await original<typeof import("@tanstack/react-router")>()),
  useRouterState: () => useQueryClient() === quick,
  Outlet: () => <div>Items</div>,
}));
vi.mock("./AppShell", async () => {
  const { AutoLock } = await import("./AutoLock");
  return {
    AppShell: ({ children }: { children: ReactNode }) => (
      <>
        <AutoLock />
        {children}
      </>
    ),
  };
});
vi.mock("./FirstRun", () => ({ FirstRun: () => <div>Emergency Kit</div> }));
vi.mock("./SshAgentEvents", () => ({ SshAgentEvents: () => null }));
vi.mock("./WidgetGeneratorEvents", () => ({ WidgetGeneratorEvents: () => null }));

function mount(client: QueryClient) {
  const { container } = render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <TooltipProvider>
          <RootLayout />
        </TooltipProvider>
      </QueryClientProvider>
    </I18nProvider>,
  );
  return within(container);
}

afterEach(async () => {
  cleanup();
  await backend.vaultLock();
  await backend.vaultReset();
});

it("shows the account unlocked in Quick Access on main focus and forgets both caches on Lock", async () => {
  let show!: () => void;
  let hide!: () => void;
  vi.mocked(backend.onQuickShown).mockImplementationOnce(async (listener) => {
    show = listener;
    return () => {};
  });
  vi.mocked(backend.onQuickHidden).mockImplementationOnce(async (listener) => {
    hide = () => listener([]);
    return () => {};
  });
  const password = "fixture-password";
  await backend.vaultCreate(password);
  await backend.vaultLock();
  const main = createQueryClient();
  quick = createQueryClient();
  const panel = mount(quick);
  await panel.findByText("Unlock vault");
  const first = mount(main);
  await first.findByText("Unlock vault");
  fireEvent.change(panel.getByLabelText("Master password"), { target: { value: password } });
  fireEvent.click(panel.getByRole("button", { name: "Unlock" }));
  await panel.findByText("Items");
  quick.setQueryData(["items"], ["fixture"]);
  act(hide);
  expect(panel.queryByText("Items")).toBeNull();
  fireEvent.focus(window);
  await waitFor(() => expect(main.getQueryData(vaultStatusQuery.queryKey)).toBe("unlocked"));
  await first.findByText("Items");

  main.setQueryData(["items"], ["fixture"]);
  await act(async () => {
    await backend.vaultLock();
  });
  await first.findByText("Unlock vault");
  for (const client of [main, quick]) expect(client.getQueryData(["items"])).toBeUndefined();
  act(show);
  await panel.findByText("Unlock vault");
});

it("keeps the first-run kit on focus even though creation has unlocked the account", async () => {
  const main = createQueryClient();
  const first = mount(main);
  await first.findByText("Emergency Kit");
  await backend.vaultCreate("fixture-password");
  await act(async () => {
    fireEvent.focus(window);
  });
  expect(main.getQueryData(vaultStatusQuery.queryKey)).toBe("uninitialized");
  expect(first.getByText("Emergency Kit")).toBeTruthy();
});
