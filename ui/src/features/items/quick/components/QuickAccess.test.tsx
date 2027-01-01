import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { backend, type ItemSummary } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { QuickAccess } from "./QuickAccess";

vi.mock("@/lib/backend", async (load) => ({
  ...(await load<typeof import("@/lib/backend")>()),
  backend: {
    onQuickShown: vi.fn(async () => () => {}),
    itemList: vi.fn(),
    itemSearch: vi.fn(),
    itemCopy: vi.fn(async () => null),
    quickHide: vi.fn(async () => null),
  },
}));
afterEach(cleanup);

const bank: ItemSummary = {
  id: "bank",
  vault_id: "personal",
  kind: "login",
  title: "Bank",
  subtitle: null,
  tags: [],
  favorite: false,
  has_url: false,
  trashed: false,
  modified: null,
  created: null,
  last_used: 40,
};

it("copies only the current search result after composition ends", async () => {
  const travel = { ...bank, id: "travel", title: "Travel", last_used: 5 };
  vi.mocked(backend.itemList).mockResolvedValue([bank, travel]);
  let finish: ((ids: string[]) => void) | undefined;
  vi.mocked(backend.itemSearch)
    .mockResolvedValueOnce(["personal:bank", "personal:travel"])
    .mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finish = resolve;
        }),
    );
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <QuickAccess />
      </QueryClientProvider>
    </I18nProvider>,
  );
  const input = screen.getByRole("combobox");
  await screen.findByRole("option", { name: "Bank" });
  fireEvent.change(input, { target: { value: "a" } });
  fireEvent.keyDown(input, { key: "Enter" });
  expect(backend.itemCopy).not.toHaveBeenCalled();
  await screen.findByRole("option", { name: "Bank" });
  fireEvent.change(input, { target: { value: "av" } });
  await waitFor(() => expect(finish).toBeTypeOf("function"));
  fireEvent.keyDown(input, { key: "Enter" });
  expect(backend.itemCopy).not.toHaveBeenCalled();
  await act(async () => {
    finish?.(["personal:travel"]);
  });
  await screen.findByRole("option", { name: "Travel" });
  fireEvent.keyDown(input, { key: "Enter", isComposing: true });
  fireEvent.keyDown(input, { key: "Enter", shiftKey: true });
  expect(backend.itemCopy).not.toHaveBeenCalled();
  fireEvent.keyDown(input, { key: "Enter" });
  await waitFor(() => expect(backend.quickHide).toHaveBeenCalledOnce());
  expect(backend.itemCopy).toHaveBeenCalledExactlyOnceWith("personal:travel", "password");
});
