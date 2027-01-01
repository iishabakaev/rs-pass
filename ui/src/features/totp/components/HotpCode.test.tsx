import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { onlineManager, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { BackendError, backend, type CustomHotpSource } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { useReauth } from "@/lib/reauth";
import { HotpCode } from "./HotpCode";

vi.mock("@/lib/backend", async (original) => ({
  ...(await original<typeof import("@/lib/backend")>()),
  backend: {
    totpHotpAuthority: vi.fn(),
    totpConsumeHotp: vi.fn(),
    totpConsumeCustomHotp: vi.fn(),
    totpCode: vi.fn(),
  },
}));

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.mocked(backend.totpConsumeHotp).mockReset();
  vi.mocked(backend.totpConsumeCustomHotp).mockReset();
  onlineManager.setOnline(true);
  useReauth.setState({ open: false });
});

function panel(editable = true, source?: CustomHotpSource, current = true) {
  vi.mocked(backend.totpHotpAuthority).mockResolvedValue({
    current,
    primary: true,
    custom: source ? [source] : [],
    device: { id: "local", name: null },
    targets: [],
  });
  const client = createQueryClient();
  const invalidate = vi.spyOn(client, "invalidateQueries");
  const rendered = render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <HotpCode itemId="hotp-item" editable={editable} source={source} />
      </QueryClientProvider>
    </I18nProvider>,
  );
  return { ...rendered, invalidate, client };
}

const button = () =>
  screen.getByRole<HTMLButtonElement>("button", { name: "Generate and copy next code" });

it("waits for an explicit click and prevents concurrent consumption", async () => {
  onlineManager.setOnline(false);
  let finish: (result: null) => void = () => {};
  const consume = vi.mocked(backend.totpConsumeHotp).mockImplementation(
    () =>
      new Promise<null>((resolve) => {
        finish = resolve;
      }),
  );
  const { invalidate } = panel();
  await waitFor(() => expect(button().disabled).toBe(false));
  expect(consume).not.toHaveBeenCalled();
  expect(backend.totpCode).not.toHaveBeenCalled();
  expect(screen.getByText(/Each click saves the next counter/)).toBeTruthy();
  act(() => {
    fireEvent.click(button());
    fireEvent.click(button());
  });
  await waitFor(() => expect(consume).toHaveBeenCalledExactlyOnceWith("hotp-item"));
  expect(button().disabled).toBe(true);
  fireEvent.click(button());
  expect(consume).toHaveBeenCalledTimes(1);
  await act(() => finish(null));
  await waitFor(() => expect(button().disabled).toBe(false));
  expect(invalidate).toHaveBeenCalledWith({ queryKey: ["items"] });
  fireEvent.click(button());
  await waitFor(() => expect(consume).toHaveBeenCalledTimes(2));
  await act(() => finish(null));
});

it.each([{ id: "stable-field-id" }, { label: " Exact Label " }])(
  "consumes the exact custom selector %o once and never falls back to the built-in field",
  async (source) => {
    const consume = vi
      .mocked(backend.totpConsumeCustomHotp)
      .mockRejectedValueOnce(new BackendError("not_found"))
      .mockResolvedValue(null);
    const { invalidate } = panel(true, source);
    await waitFor(() => expect(button().disabled).toBe(false));
    expect(consume).not.toHaveBeenCalled();
    expect(backend.totpCode).not.toHaveBeenCalled();
    act(() => {
      fireEvent.click(button());
      fireEvent.click(button());
    });
    await waitFor(() => expect(consume).toHaveBeenCalledExactlyOnceWith("hotp-item", source));
    await waitFor(() => expect(button().disabled).toBe(false));
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["items"] });
    expect(backend.totpConsumeHotp).not.toHaveBeenCalled();
    fireEvent.click(button());
    await waitFor(() => expect(consume).toHaveBeenCalledTimes(2));
  },
);

it("refreshes the committed revision after failure and retries only after another click", async () => {
  const consume = vi
    .mocked(backend.totpConsumeHotp)
    .mockRejectedValueOnce(new BackendError("internal", "DESK-TOTP-APP"))
    .mockResolvedValue(null);
  const { invalidate } = panel();
  await waitFor(() => expect(button().disabled).toBe(false));
  fireEvent.click(button());
  await screen.findByText("DESK-TOTP-APP");
  await waitFor(() => expect(button().disabled).toBe(false));
  expect(consume).toHaveBeenCalledTimes(1);
  expect(invalidate).toHaveBeenCalledWith({ queryKey: ["items"] });
  fireEvent.click(button());
  await waitFor(() => expect(consume).toHaveBeenCalledTimes(2));
  await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
});

it("keeps a viewer from consuming and opens reauthentication without replaying consumption", async () => {
  const consume = vi
    .mocked(backend.totpConsumeHotp)
    .mockRejectedValue(new BackendError("reauth_required"));
  const viewer = panel(false);
  expect(button().disabled).toBe(true);
  fireEvent.click(button());
  expect(consume).not.toHaveBeenCalled();
  viewer.unmount();
  panel();
  await waitFor(() => expect(button().disabled).toBe(false));
  fireEvent.click(button());
  await waitFor(() => expect(useReauth.getState().open).toBe(true));
  expect(consume).toHaveBeenCalledTimes(1);
  useReauth.getState().close();
  expect(consume).toHaveBeenCalledTimes(1);
});

it.each([undefined, { id: "field" }, { label: "Legacy" }])(
  "blocks a stale source after transfer and rechecks the exact source after sync (%o)",
  async (source) => {
    const { client } = panel(true, source, false);
    await waitFor(() => expect(client.isFetching()).toBe(0));
    expect(button().disabled).toBe(true);
    fireEvent.click(button());
    expect(backend.totpConsumeHotp).not.toHaveBeenCalled();
    expect(backend.totpConsumeCustomHotp).not.toHaveBeenCalled();
    const authority = { current: true, device: { id: "local", name: null }, targets: [] };
    vi.mocked(backend.totpHotpAuthority).mockResolvedValue({
      ...authority,
      primary: false,
      custom: [{ id: "other" }],
    });
    await act(async () => {
      await client.invalidateQueries({ queryKey: ["sync"] });
    });
    expect(button().disabled).toBe(true);
    vi.mocked(backend.totpHotpAuthority).mockResolvedValue({
      ...authority,
      primary: true,
      custom: source ? [source] : [],
    });
    await act(async () => {
      await client.invalidateQueries({ queryKey: ["sync"] });
    });
    await waitFor(() => expect(button().disabled).toBe(false));
  },
);
