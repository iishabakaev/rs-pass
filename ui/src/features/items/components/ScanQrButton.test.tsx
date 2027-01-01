import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { toast } from "sonner";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { TooltipProvider } from "@/components/ui/tooltip";
import { backend } from "@/lib/backend";
import type { OtpScan } from "@/lib/bindings";
import { createQueryClient } from "@/lib/query-client";
import { ScanQrButton } from "./ScanQrButton";

vi.mock("@/lib/backend", async (load) => ({
  ...(await load<typeof import("@/lib/backend")>()),
  backend: {
    autofillInfo: vi.fn(),
    totpScanQrCamera: vi.fn(),
    totpCancelQrCamera: vi.fn(),
    totpScanQrImage: vi.fn(),
  },
}));
vi.mock("sonner", () => ({ toast: { error: vi.fn() } }));

const uri = "otpauth://totp/example?secret=JBSWY3DPEHPK3PXP";

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(backend.autofillInfo).mockResolvedValue({
    platform: "ios",
    supported: true,
    enabled: true,
    suggest_locked: true,
  });
  vi.mocked(backend.totpCancelQrCamera).mockResolvedValue(null);
});
afterEach(cleanup);

async function renderScanner() {
  const client = createQueryClient();
  const onValue = vi.fn();
  const view = render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <TooltipProvider>
          <ScanQrButton onValue={onValue} />
        </TooltipProvider>
      </QueryClientProvider>
    </I18nProvider>,
  );
  const camera = await screen.findByRole<HTMLButtonElement>("button", {
    name: "Scan QR code with camera",
  });
  return { client, onValue, view, camera };
}

it("delivers the setup URI only to the form after the camera button is pressed", async () => {
  vi.mocked(backend.totpScanQrCamera).mockResolvedValue({ status: "setup", uri });
  const { client, onValue, camera } = await renderScanner();
  expect(backend.totpScanQrCamera).not.toHaveBeenCalled();
  fireEvent.click(camera);
  await waitFor(() => expect(onValue).toHaveBeenCalledExactlyOnceWith(uri));
  expect(backend.totpScanQrImage).not.toHaveBeenCalled();
  expect(screen.queryByText(uri)).toBeNull();
  expect(toast.error).not.toHaveBeenCalled();
  expect(client.getMutationCache().getAll()).toHaveLength(0);
  expect(JSON.stringify(client.getQueriesData({}))).not.toContain(uri);
});

it.each(["cancelled", "invalid", "unavailable"] as const)(
  "preserves the existing setup value when the camera returns %s",
  async (status) => {
    vi.mocked(backend.totpScanQrCamera).mockResolvedValue({ status });
    const { camera, onValue } = await renderScanner();
    fireEvent.click(camera);
    await waitFor(() => expect(camera.disabled).toBe(false));
    expect(onValue).not.toHaveBeenCalled();
    expect(toast.error).toHaveBeenCalledTimes(status === "cancelled" ? 0 : 1);
  },
);

it("cancels the pending scan on unmount and ignores its late setup URI", async () => {
  let finish: ((result: OtpScan) => void) | undefined;
  vi.mocked(backend.totpScanQrCamera).mockImplementation(
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  const { view, camera, onValue } = await renderScanner();
  fireEvent.click(camera);
  const scanId = vi.mocked(backend.totpScanQrCamera).mock.calls[0]?.[0];
  expect(scanId).toEqual(expect.any(Number));
  view.unmount();
  expect(backend.totpCancelQrCamera).toHaveBeenCalledExactlyOnceWith(scanId);
  await act(async () => {
    finish?.({ status: "setup", uri });
  });
  expect(onValue).not.toHaveBeenCalled();
  expect(toast.error).not.toHaveBeenCalled();
});

it("applies a picked image only to the same mounted editor, including across lock", async () => {
  const scan = vi.mocked(backend.totpScanQrImage);
  let deliver: ((result: string) => void) | undefined;
  scan
    .mockResolvedValueOnce(null)
    .mockResolvedValueOnce(uri)
    .mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          deliver = resolve;
        }),
    );
  const { view, camera, onValue } = await renderScanner();
  const button = screen.getByRole("button", { name: "Scan QR code from image" });
  fireEvent.click(button);
  await waitFor(() => expect(camera.disabled).toBe(false));
  expect(onValue).not.toHaveBeenCalled();
  fireEvent.click(button);
  await waitFor(() => expect(onValue).toHaveBeenCalledExactlyOnceWith(uri));
  fireEvent.click(button);
  expect(camera.disabled).toBe(true);
  view.unmount();
  const reopened = await renderScanner();
  await act(async () => {
    deliver?.(uri);
  });
  expect(reopened.onValue).not.toHaveBeenCalled();
  expect(onValue).toHaveBeenCalledTimes(1);
});
