import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { TooltipProvider } from "@/components/ui/tooltip";
import { backend, itemKey } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { routeTree } from "@/routeTree.gen";
import { itemQuery } from "../api/items";

beforeAll(async () => {
  await backend.vaultCreate("correct horse battery");
});
afterEach(cleanup);

function renderAt(path: string) {
  const queryClient = createQueryClient();
  const router = createRouter({
    routeTree,
    context: { queryClient },
    history: createMemoryHistory({ initialEntries: [path] }),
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
  return router;
}

async function openNewLogin() {
  const router = renderAt("/items/new?type=login");
  // The whole route tree loads first; slow on CI runners.
  const title = await screen.findByLabelText("Title", undefined, { timeout: 10_000 });
  fireEvent.change(title, { target: { value: "Draft" } });
  return { router, title: () => screen.getByLabelText<HTMLInputElement>("Title") };
}

describe("new item draft", () => {
  it("survives typing in search", async () => {
    const { router, title } = await openNewLogin();
    fireEvent.change(screen.getByLabelText("Search items"), { target: { value: "/github" } });
    await waitFor(() => expect(router.state.location.search).toMatchObject({ q: "/github" }));
    expect(router.state.location.pathname).toBe("/items/new");
    expect(title().value).toBe("Draft");
  });

  it("saves on Ctrl+Enter and Cmd+Enter", async () => {
    for (const modifier of [{ ctrlKey: true }, { metaKey: true }]) {
      const { router, title } = await openNewLogin();
      fireEvent.keyDown(title(), { key: "Enter", ...modifier });
      await waitFor(() => expect(router.state.location.pathname).not.toBe("/items/new"));
      expect(router.state.location.pathname).toMatch(/^\/items\/[^/]+$/);
      cleanup();
    }
  });

  it("saves from the phone toolbar without a browser submit event", async () => {
    const match = globalThis.matchMedia;
    const viewport = vi
      .spyOn(globalThis, "matchMedia")
      .mockImplementation((query) => ({ ...match(query), matches: false }));
    const intercept = (event: Event) => {
      event.preventDefault();
      event.stopPropagation();
    };
    document.addEventListener("submit", intercept, true);
    try {
      const { router } = await openNewLogin();
      fireEvent.change(screen.getByLabelText("Username"), { target: { value: "phone user" } });
      fireEvent.click(within(screen.getByRole("banner")).getByRole("button", { name: "Save" }));
      await waitFor(
        () => {
          expect(router.state.matches.at(-1)?.routeId).toBe("/items/$itemId/");
          expect(screen.getByText("phone user")).toBeTruthy();
        },
        { timeout: 10_000 },
      );
    } finally {
      cleanup();
      document.removeEventListener("submit", intercept, true);
      viewport.mockRestore();
    }
  });

  it("asks before navigating away and keeps the draft on cancel", async () => {
    const { router, title } = await openNewLogin();
    act(() => void router.navigate({ to: "/items", search: { kind: "card" } }));
    fireEvent.click(await screen.findByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByText("Discard unsaved changes?")).toBeNull());
    expect(router.state.location.pathname).toBe("/items/new");
    expect(title().value).toBe("Draft");

    act(() => void router.navigate({ to: "/items" }));
    fireEvent.click(await screen.findByRole("button", { name: "Discard" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/items"));
  });
});

describe("editing an item", () => {
  const login = {
    kind: "login" as const,
    title: "Work account",
    tags: [],
    favorite: false,
    notes: "",
    fields: { urls: ["https://first.example"] },
    secrets: {},
    custom: [],
  };
  const latest = {
    ...login,
    notes: "From sync",
    fields: { urls: ["https://first.example", "https://added.example"] },
  };

  it("favorites from a stale phone card without overwriting Add site or sync", async () => {
    const match = globalThis.matchMedia;
    const viewport = vi
      .spyOn(globalThis, "matchMedia")
      .mockImplementation((query) => ({ ...match(query), matches: false }));
    try {
      const id = await backend.itemCreate(login, null);
      const initial = await backend.itemGet(id);
      const key = itemKey(initial.vault_id, id);
      const router = renderAt(`/items/${key}`);
      const star = await within(await screen.findByRole("banner")).findByRole("button", {
        name: "Add to favorites",
      });
      await backend.itemUpdate(id, latest, initial.revision);
      let release = () => {};
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      const client = router.options.context.queryClient;
      const query = itemQuery(key);
      const refetch = client.prefetchQuery({
        queryKey: query.queryKey,
        staleTime: 0,
        queryFn: async () => {
          await gate;
          return backend.itemGet(key);
        },
      });
      try {
        expect(client.getQueryState(query.queryKey)?.fetchStatus).toBe("fetching");
        fireEvent.click(star);
        await waitFor(async () => expect((await backend.itemGet(id)).favorite).toBe(true));
      } finally {
        release();
        await refetch;
      }
      expect(await backend.itemGet(id)).toMatchObject({
        notes: latest.notes,
        fields: latest.fields,
      });
    } finally {
      viewport.mockRestore();
    }
  });

  it("keeps the original revision and draft after a competing update", async () => {
    const id = await backend.itemCreate(login, null);
    const initial = await backend.itemGet(id);
    const router = renderAt(`/items/${id}/edit`);
    const title = await screen.findByLabelText<HTMLInputElement>("Title");
    fireEvent.change(title, { target: { value: "My draft" } });
    await backend.itemUpdate(id, latest, initial.revision);
    await act(async () => {
      await router.options.context.queryClient.invalidateQueries({ queryKey: ["items"] });
    });
    fireEvent.keyDown(title, { key: "Enter", ctrlKey: true });
    expect(await screen.findByText(/This item changed/)).toBeTruthy();
    expect(title.value).toBe("My draft");
    expect(await backend.itemGet(id)).toMatchObject({ title: login.title, notes: latest.notes });
  });

  it("shows a stored one-time password secret on request, outside the form", async () => {
    const id = await backend.itemCreate(
      {
        kind: "login",
        title: "With 2FA",
        tags: [],
        favorite: false,
        notes: "",
        fields: {},
        secrets: { totp: "JBSWY3DPEHPK3PXP" },
        custom: [],
      },
      null,
    );
    renderAt(`/items/${id}/edit`);
    const input = await screen.findByLabelText<HTMLInputElement>(
      "One-time password secret",
      undefined,
      { timeout: 10_000 },
    );
    expect(input.value).toBe("");
    fireEvent.click(screen.getByRole("button", { name: "Show current value" }));
    expect(await screen.findByText("JBSWY3DPEHPK3PXP")).toBeTruthy();
    expect(input.value).toBe("");
  });
});
