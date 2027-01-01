import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { TooltipProvider } from "@/components/ui/tooltip";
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
    history: createMemoryHistory({ initialEntries: ["/settings?section=vaults"] }),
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

it.each(["desktop", "android", "ios"] as const)(
  "%s family setup creates a separate vault and keeps invitations explicitly verified",
  async (platform) => {
    const mock = createMockBackend({ platform });
    backendRef.current = mock;
    const password = "correct horse battery";
    await mock.vaultCreate(password);
    const personalNote = await mock.itemCreate(
      {
        kind: "note",
        title: "Private note",
        tags: [],
        favorite: false,
        notes: "",
        fields: {},
        secrets: { body: "For my account only" },
        custom: [],
      },
      null,
    );
    const personalItem = await mock.itemGet(personalNote);
    const existing = await mock.vaultAdd("Family");
    const before = await mock.vaultList();
    const add = vi.spyOn(mock, "vaultAdd");
    const share = vi.spyOn(mock, "vaultShare");
    renderSettings();

    const preset = await screen.findByRole(
      "button",
      { name: "Create a family vault…" },
      { timeout: 10_000 },
    );
    fireEvent.click(preset);
    expect((screen.getByLabelText("Family vault name") as HTMLInputElement).value).toBe("Family");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(add).not.toHaveBeenCalled();
    expect(await mock.vaultList()).toEqual(before);

    fireEvent.click(screen.getByRole("button", { name: "Create a family vault…" }));
    const name = screen.getByLabelText("Family vault name");
    for (const invalid of ["   ", "a".repeat(65)]) {
      fireEvent.change(name, { target: { value: invalid } });
      fireEvent.click(screen.getByRole("button", { name: "Create and invite" }));
      expect(await screen.findByText("Use 1–64 characters.")).toBeTruthy();
      expect(add).not.toHaveBeenCalled();
      expect(await mock.vaultList()).toEqual(before);
      expect(screen.queryByRole("dialog")).toBeNull();
    }
    fireEvent.change(name, { target: { value: "family" } });
    fireEvent.click(screen.getByRole("button", { name: "Create and invite" }));
    expect(await screen.findByText("Another vault already has this name.")).toBeTruthy();
    expect(await mock.vaultList()).toEqual(before);
    expect(screen.queryByRole("dialog")).toBeNull();

    fireEvent.change(name, { target: { value: "Our household" } });
    fireEvent.click(screen.getByRole("button", { name: "Create and invite" }));
    let dialog = await screen.findByRole("dialog", { name: "Sharing: Our household" });
    const family = (await mock.vaultList()).find((vault) => vault.name === "Our household");
    expect(family).toMatchObject({ personal: false, role: "owner", items: 0, shared: false });
    expect(family?.id).not.toBe(existing.id);
    expect(family).toBeDefined();
    const id = family?.id ?? "";
    expect(await mock.vaultMembers(id)).toHaveLength(1);
    expect(await mock.syncStatus(id)).toMatchObject({ folder: null, server: null, p2p: null });
    expect(share).not.toHaveBeenCalled();
    expect((await mock.vaultList()).slice(0, 2)).toEqual(before);

    fireEvent.click(within(dialog).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect((await mock.vaultList()).find((vault) => vault.id === id)).toEqual(family);
    fireEvent.click(screen.getByRole("button", { name: "Sharing for Our household" }));
    dialog = await screen.findByRole("dialog", { name: "Sharing: Our household" });
    const memberKey = `rsmk1-${"familymember".repeat(4)}`;
    fireEvent.change(within(dialog).getByLabelText("Member key"), {
      target: { value: memberKey.toUpperCase() },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Check key" }));
    const match = await within(dialog).findByRole("checkbox", { name: "The safety numbers match" });
    const invite = within(dialog).getByRole("button", { name: "Invite" }) as HTMLButtonElement;
    expect(within(dialog).getByRole("combobox", { name: "Role" }).textContent).toContain("Editor");
    expect(invite.disabled).toBe(true);
    fireEvent.click(match);
    expect(invite.disabled).toBe(true);
    fireEvent.click(match);
    fireEvent.change(within(dialog).getByLabelText("Master password"), {
      target: { value: "wrong" },
    });
    expect(invite.disabled).toBe(true);
    expect(share).not.toHaveBeenCalled();
    fireEvent.click(match);
    fireEvent.click(invite);
    expect(await within(dialog).findByText("Wrong password or Secret Key.")).toBeTruthy();
    expect(await mock.vaultMembers(id)).toHaveLength(1);
    fireEvent.change(within(dialog).getByLabelText("Master password"), {
      target: { value: password },
    });
    fireEvent.click(invite);
    expect(
      await within(dialog).findByText("Invited. The invite is published on the next sync."),
    ).toBeTruthy();
    expect(share).toHaveBeenLastCalledWith(id, memberKey, "editor", password);
    expect((await mock.vaultMembers(id)).filter((member) => !member.me)).toMatchObject([
      { role: "editor" },
    ]);
    expect((await mock.vaultList()).slice(0, 2)).toEqual(before);
    expect(await mock.vaultMembers(existing.id)).toHaveLength(1);
    expect(await mock.itemGet(personalNote)).toEqual(personalItem);
    expect(await mock.itemReveal(personalNote, "body")).toBe("For my account only");
    expect(await mock.itemList({ vault: id })).toEqual([]);
  },
);
