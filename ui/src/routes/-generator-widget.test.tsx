import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { TooltipProvider } from "@/components/ui/tooltip";
import { setVaultStatus } from "@/features/vault/api/status";
import type { Backend } from "@/lib/backend";
import { createMockBackend } from "@/lib/mock/backend";
import { createQueryClient } from "@/lib/query-client";
import { routeTree } from "@/routeTree.gen";

const backendRef = vi.hoisted(() => ({ current: undefined as Backend | undefined }));
vi.mock("@/lib/backend", async (original) => ({
  ...(await original<typeof import("@/lib/backend")>()),
  backend: new Proxy({}, { get: (_, key) => backendRef.current?.[key as keyof Backend] }),
}));

afterEach(cleanup);

const password = "correct horse battery";

it.each(["android", "ios"] as const)(
  "opens Generator after cold unlock and on a warm widget tap on %s",
  async (platform) => {
    const mock = createMockBackend({ platform });
    let pending = true;
    let wake: (() => void) | undefined;
    mock.generatorWidgetTake = async () => {
      const taken = pending;
      pending = false;
      return taken;
    };
    mock.onGeneratorWidgetRequested = async (listener) => {
      wake = listener;
      return () => {
        wake = undefined;
      };
    };
    backendRef.current = mock;
    await mock.vaultCreate(password);
    await mock.vaultLock();

    const queryClient = createQueryClient();
    const router = createRouter({
      routeTree,
      context: { queryClient },
      history: createMemoryHistory({ initialEntries: ["/items"] }),
    });
    render(
      <I18nProvider i18n={i18n}>
        <QueryClientProvider client={queryClient}>
          <TooltipProvider>
            <RouterProvider router={router} />
          </TooltipProvider>
        </QueryClientProvider>
      </I18nProvider>,
    );

    await waitFor(() => expect(router.state.location.pathname).toBe("/generator"));
    const field = await screen.findByLabelText("Master password");
    expect(screen.queryByLabelText("Generated value")).toBeNull();
    fireEvent.change(field, { target: { value: password } });
    fireEvent.click(screen.getByRole("button", { name: "Unlock" }));
    await screen.findByLabelText("Generated value");

    await act(() => router.navigate({ to: "/items" }));
    expect(router.state.location.pathname).toBe("/items");
    pending = true;
    act(() => wake?.());
    await waitFor(() => expect(router.state.location.pathname).toBe("/generator"));

    await mock.vaultLock();
    act(() => setVaultStatus(queryClient, "locked"));
    await act(() => router.navigate({ to: "/items" }));
    pending = true;
    act(() => wake?.());
    await waitFor(() => expect(router.state.location.pathname).toBe("/generator"));
    expect(screen.queryByLabelText("Generated value")).toBeNull();
    await screen.findByLabelText("Master password");
  },
);
