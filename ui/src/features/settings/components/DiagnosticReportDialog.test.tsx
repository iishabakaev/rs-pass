import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { toast } from "sonner";
import { afterEach, expect, it, vi } from "vitest";
import type { Platform } from "@/lib/backend";
import { BackendError, backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { DiagnosticReportDialog } from "./DiagnosticReportDialog";

const platform = vi.hoisted(() => ({ value: "desktop" as Platform | undefined }));
vi.mock("@/lib/backend", async (original) => ({
  ...(await original<typeof import("@/lib/backend")>()),
  backend: {
    settingsDiagnosticArchive: vi.fn(),
    settingsDiagnosticSave: vi.fn(),
    settingsDiagnosticReport: vi.fn(),
  },
}));
vi.mock("@/lib/platform", () => ({
  usePlatform: () => platform.value,
  isMobilePlatform: (value: Platform | undefined) => value === "android" || value === "ios",
}));

const REVIEWED = "rs-pass diagnostic report\nreviewed log\nextension snapshot\n";
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  platform.value = "desktop";
});

function preview() {
  const close = vi.fn();
  const client = createQueryClient();
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <DiagnosticReportDialog report={REVIEWED} onClose={close} />
      </QueryClientProvider>
    </I18nProvider>,
  );
  return close;
}

it("saves the frozen ZIP snapshot offline and serializes saving and closing", async () => {
  let finish: (saved: boolean) => void = () => {};
  const archived = vi.spyOn(backend, "settingsDiagnosticArchive").mockImplementation(
    () =>
      new Promise<boolean>((resolve) => {
        finish = resolve;
      }),
  );
  const textSave = vi.spyOn(backend, "settingsDiagnosticSave");
  const report = vi.spyOn(backend, "settingsDiagnosticReport");
  const { onlineManager } = await import("@tanstack/react-query");
  onlineManager.setOnline(false);
  try {
    const close = preview();
    fireEvent.click(screen.getByRole("button", { name: "Save ZIP…" }));
    await waitFor(() => expect(archived).toHaveBeenCalledWith(REVIEWED));
    for (const name of ["Cancel", "Save…", "Save ZIP…"]) {
      expect((screen.getByRole("button", { name }) as HTMLButtonElement).disabled).toBe(true);
    }
    fireEvent.keyDown(screen.getByRole("dialog"), { key: "Escape" });
    expect(close).not.toHaveBeenCalled();
    finish(true);
    await waitFor(() => expect(close).toHaveBeenCalledOnce());
    expect(textSave).not.toHaveBeenCalled();
    expect(report).not.toHaveBeenCalled();
  } finally {
    onlineManager.setOnline(true);
  }
});

it("retains the same preview after cancellation and failure, then retries", async () => {
  const archive = vi
    .spyOn(backend, "settingsDiagnosticArchive")
    .mockResolvedValueOnce(false)
    .mockRejectedValueOnce(new BackendError("file_exists", "DESK-DEBUG-IO-EXISTS"))
    .mockResolvedValueOnce(true);
  const close = preview();
  const save = () => fireEvent.click(screen.getByRole("button", { name: "Save ZIP…" }));
  save();
  await waitFor(() => expect(archive).toHaveBeenCalledTimes(1));
  await waitFor(() =>
    expect((screen.getByRole("button", { name: "Save ZIP…" }) as HTMLButtonElement).disabled).toBe(
      false,
    ),
  );
  expect(close).not.toHaveBeenCalled();
  save();
  await waitFor(() => expect(archive).toHaveBeenCalledTimes(2));
  await waitFor(() =>
    expect((screen.getByRole("button", { name: "Save ZIP…" }) as HTMLButtonElement).disabled).toBe(
      false,
    ),
  );
  expect(close).not.toHaveBeenCalled();
  expect(
    (screen.getByRole("textbox", { name: "Report contents" }) as HTMLTextAreaElement).value,
  ).toBe(REVIEWED);
  save();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(archive.mock.calls).toEqual([[REVIEWED], [REVIEWED], [REVIEWED]]);
});

it("keeps ZIP actions unavailable before platform detection", () => {
  platform.value = undefined;
  preview();
  expect(screen.queryByRole("button", { name: "Save ZIP…" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Share ZIP…" })).toBeNull();
});

it.each(["ios", "android"] as const)(
  "shares the frozen ZIP offline on %s and retains preview for retry",
  async (value) => {
    platform.value = value;
    let finish: (saved: boolean) => void = () => {};
    const archive = vi
      .spyOn(backend, "settingsDiagnosticArchive")
      .mockImplementationOnce(
        () =>
          new Promise<boolean>((resolve) => {
            finish = resolve;
          }),
      )
      .mockRejectedValueOnce(new BackendError("internal", "MOB-DEBUG-APP"))
      .mockResolvedValueOnce(true);
    const text = vi.spyOn(backend, "settingsDiagnosticSave").mockResolvedValue(false);
    const report = vi.spyOn(backend, "settingsDiagnosticReport");
    const success = vi.spyOn(toast, "success");
    const { onlineManager } = await import("@tanstack/react-query");
    onlineManager.setOnline(false);
    try {
      const close = preview();
      const shareZip = () => fireEvent.click(screen.getByRole("button", { name: "Share ZIP…" }));
      const ready = () =>
        waitFor(() =>
          expect(
            (screen.getByRole("button", { name: "Share ZIP…" }) as HTMLButtonElement).disabled,
          ).toBe(false),
        );
      shareZip();
      await waitFor(() => expect(archive).toHaveBeenCalledWith(REVIEWED));
      for (const name of ["Cancel", "Share…", "Share ZIP…"]) {
        expect((screen.getByRole("button", { name }) as HTMLButtonElement).disabled).toBe(true);
      }
      fireEvent.keyDown(screen.getByRole("dialog"), { key: "Escape" });
      expect(close).not.toHaveBeenCalled();
      finish(false);
      await ready();
      shareZip();
      await waitFor(() => expect(archive).toHaveBeenCalledTimes(2));
      await ready();
      shareZip();
      await waitFor(() => expect(archive).toHaveBeenCalledTimes(3));
      await ready();
      expect(text).not.toHaveBeenCalled();
      fireEvent.click(screen.getByRole("button", { name: "Share…" }));
      await waitFor(() => expect(text).toHaveBeenCalledWith(REVIEWED));
      await ready();
      expect(close).not.toHaveBeenCalled();
      expect(success).not.toHaveBeenCalled();
      expect(report).not.toHaveBeenCalled();
      expect(archive.mock.calls).toEqual([[REVIEWED], [REVIEWED], [REVIEWED]]);
      expect(
        (screen.getByRole("textbox", { name: "Report contents" }) as HTMLTextAreaElement).value,
      ).toBe(REVIEWED);
    } finally {
      onlineManager.setOnline(true);
    }
  },
);
