import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { HotpAuthority } from "./HotpAuthority";
import { HotpCode } from "./HotpCode";

vi.mock("@/lib/backend", () => ({
  backend: {
    totpHotpAuthority: vi.fn(),
    totpTransferHotp: vi.fn(),
    totpConsumeHotp: vi.fn(),
    totpConsumeCustomHotp: vi.fn(),
  },
}));

it("requires choosing and confirming the destination before saving a handoff", async () => {
  const device = { id: "local", name: "This computer" };
  const target = { id: "destination-id", name: "Phone" };
  const authority = vi.mocked(backend.totpHotpAuthority).mockResolvedValue({
    current: true,
    primary: true,
    custom: [{ id: "field" }],
    device,
    targets: [target],
  });
  const transfer = vi.mocked(backend.totpTransferHotp).mockImplementation(async () => {
    authority.mockResolvedValue({
      current: false,
      primary: false,
      custom: [],
      device: target,
      targets: [target],
    });
    return null;
  });
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <HotpAuthority itemId="item" editable />
        <HotpCode itemId="item" editable />
        <HotpCode itemId="item" editable source={{ id: "field" }} />
      </QueryClientProvider>
    </I18nProvider>,
  );
  const open = await screen.findByRole("button", { name: "Transfer HOTP authority" });
  const codes = screen.getAllByRole<HTMLButtonElement>("button", {
    name: "Generate and copy next code",
  });
  expect(codes.map((button) => button.disabled)).toEqual([false, false]);
  fireEvent.click(open);
  const confirm = screen.getByRole<HTMLButtonElement>("button", { name: "Transfer authority" });
  expect(confirm.disabled).toBe(true);
  fireEvent.click(screen.getByRole("combobox", { name: "Destination device" }));
  fireEvent.click(await screen.findByRole("option", { name: /Phone/ }));
  expect(confirm.disabled).toBe(false);
  expect(transfer).not.toHaveBeenCalled();
  fireEvent.click(confirm);
  await waitFor(() => expect(transfer).toHaveBeenCalledExactlyOnceWith("item", "destination-id"));
  expect(await screen.findByText(/This copy cannot generate HOTP codes/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Transfer HOTP authority" })).toBeNull();
  expect(codes.map((button) => button.disabled)).toEqual([true, true]);
  for (const button of codes) fireEvent.click(button);
  expect(backend.totpConsumeHotp).not.toHaveBeenCalled();
  expect(backend.totpConsumeCustomHotp).not.toHaveBeenCalled();
});
