import { QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { useQuickPresentation } from "./useQuickPresentation";

vi.mock("@/lib/backend", () => ({
  backend: { onQuickShown: vi.fn(), onQuickHidden: vi.fn(), quickIsPresented: vi.fn() },
}));
afterEach(cleanup);

function Panel() {
  return useQuickPresentation() ? <button type="button">Unlock vault</button> : null;
}

it("keeps the prewarmed unlock UI dormant and ignores a stale visibility reply", async () => {
  let shown: () => void = () => {};
  let hidden: () => void = () => {};
  let reply: (state: boolean) => void = () => {};
  const unlisten = vi.fn();
  vi.mocked(backend.onQuickShown).mockImplementation(async (listener) => {
    shown = listener;
    return unlisten;
  });
  vi.mocked(backend.onQuickHidden).mockImplementation(async (listener) => {
    hidden = () => listener([]);
    return unlisten;
  });
  vi.mocked(backend.quickIsPresented).mockImplementation(
    () =>
      new Promise((resolve) => {
        reply = resolve;
      }),
  );
  const client = createQueryClient();
  client.setQueryData(["vault-status"], "unlocked");
  const { unmount } = render(
    <QueryClientProvider client={client}>
      <Panel />
    </QueryClientProvider>,
  );
  await waitFor(() => expect(backend.quickIsPresented).toHaveBeenCalledTimes(1));
  expect(screen.queryByRole("button")).toBeNull();
  act(shown);
  await act(async () => reply(false));
  expect(screen.getByRole("button", { name: "Unlock vault" })).toBeTruthy();
  expect(client.getQueryData(["vault-status"])).toBeUndefined();
  act(hidden);
  expect(screen.queryByRole("button")).toBeNull();
  unmount();
  expect(unlisten).toHaveBeenCalledTimes(2);
});
