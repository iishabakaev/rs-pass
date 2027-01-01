import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { TooltipProvider } from "@/components/ui/tooltip";
import type { Platform } from "@/lib/backend";
import { createMockBackend } from "@/lib/mock/backend";
import { createQueryClient } from "@/lib/query-client";
import { routeTree } from "@/routeTree.gen";

const backendRef = vi.hoisted(() => ({ current: undefined as unknown }));
vi.mock("@/lib/backend", async (original) => ({
  ...(await original<typeof import("@/lib/backend")>()),
  backend: new Proxy(
    {},
    { get: (_, name) => (backendRef.current as Record<string, unknown>)[name as string] },
  ),
}));

afterEach(cleanup);

function renderSettings() {
  const queryClient = createQueryClient();
  const router = createRouter({
    routeTree,
    context: { queryClient },
    history: createMemoryHistory({ initialEntries: ["/settings?section=security"] }),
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
}

async function createVaults(platform: Platform) {
  const mock = createMockBackend({ platform });
  backendRef.current = mock;
  await mock.vaultCreate("correct horse battery");
  const work = await mock.vaultAdd("Work");
  return { mock, work };
}

it("keeps the desktop global policy and per-vault exclusions across settings visits", async () => {
  const { mock, work } = await createVaults("desktop");
  renderSettings();
  const onlyUnlocked = await screen.findByRole(
    "switch",
    { name: "Suggest only when unlocked" },
    { timeout: 10_000 },
  );
  expect(onlyUnlocked.getAttribute("aria-checked")).toBe("false");
  const workSwitch = await screen.findByRole("switch", { name: "Suggest Work while locked" });
  fireEvent.click(workSwitch);
  await waitFor(() => expect(workSwitch.getAttribute("aria-checked")).toBe("false"));
  expect((await mock.vaultList()).find((v) => v.id === work.id)?.suggest_while_locked).toBe(false);

  fireEvent.click(onlyUnlocked);
  await waitFor(async () => expect((await mock.autofillInfo()).suggest_locked).toBe(false));
  expect(onlyUnlocked.getAttribute("aria-checked")).toBe("true");
  expect(screen.queryByRole("group", { name: "Vaults suggested while locked" })).toBeNull();

  cleanup();
  renderSettings();
  const saved = await screen.findByRole("switch", { name: "Suggest only when unlocked" });
  expect(saved.getAttribute("aria-checked")).toBe("true");
  fireEvent.click(saved);
  const restored = await screen.findByRole("switch", { name: "Suggest Work while locked" });
  expect(restored.getAttribute("aria-checked")).toBe("false");
  expect(
    screen
      .getByRole("switch", { name: "Suggest Personal while locked" })
      .getAttribute("aria-checked"),
  ).toBe("true");
  expect((await mock.autofillInfo()).suggest_locked).toBe(true);
});

it.each(["android", "ios"] as const)(
  "keeps %s locked suggestions in mobile Autofill settings",
  async (platform) => {
    await createVaults(platform);
    renderSettings();
    await screen.findByText("Lock in the background after", undefined, { timeout: 10_000 });
    expect(screen.queryByRole("switch", { name: "Suggest only when unlocked" })).toBeNull();
    fireEvent.click(screen.getByRole("link", { name: "Autofill" }));
    const suggest = await screen.findByRole("switch", { name: "Suggest while locked" });
    expect(suggest.getAttribute("aria-checked")).toBe("true");
    expect(await screen.findByRole("switch", { name: "Suggest Work while locked" })).toBeTruthy();
  },
);
