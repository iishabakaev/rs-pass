import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { TooltipProvider } from "@/components/ui/tooltip";
import { BackendError, backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { useGeneratorOptions } from "../stores/options";
import { GeneratorDialog } from "./GeneratorDialog";

vi.mock("@/lib/backend", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/backend")>()),
  backend: {
    generatorPassword: vi.fn(),
    generatorPassphrase: vi.fn(),
    generatorStrength: vi.fn(),
    generatorSetDefaults: vi.fn(),
    generatorHistoryAdd: vi.fn(),
    clipboardCopy: vi.fn(),
  },
}));

const advance = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
const used = vi.fn();

beforeEach(async () => {
  vi.useFakeTimers();
  useGeneratorOptions.setState(useGeneratorOptions.getInitialState());
  vi.mocked(backend.generatorPassword).mockResolvedValue({ value: "first", entropy_bits: 80 });
  vi.mocked(backend.generatorPassphrase).mockImplementation(
    () =>
      new Promise((resolve) => setTimeout(() => resolve({ value: "new", entropy_bits: 65 }), 50)),
  );
  vi.mocked(backend.generatorStrength).mockResolvedValue({
    score: 2,
    entropy_bits: 20,
    capped: false,
  });
  vi.mocked(backend.generatorSetDefaults).mockResolvedValue(null);
  vi.mocked(backend.generatorHistoryAdd).mockResolvedValue(null);
  vi.mocked(backend.clipboardCopy).mockResolvedValue(null);
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <TooltipProvider>
          <GeneratorDialog onUse={used} />
        </TooltipProvider>
      </QueryClientProvider>
    </I18nProvider>,
  );
  fireEvent.click(screen.getByLabelText("Generate"));
  await advance(0);
  expect(screen.getByLabelText("Generated value").textContent).toBe("first");
});

afterEach(async () => {
  cleanup();
  await advance(0);
  vi.useRealTimers();
  vi.resetAllMocks();
});

it("saves the new mode when Use closes the dialog before the debounce expires", async () => {
  let modeAtClose = "";
  let desktopMode = "password";
  vi.mocked(backend.generatorSetDefaults).mockImplementationOnce(async ({ mode }) => {
    await new Promise((resolve) => setTimeout(resolve, 10));
    desktopMode = mode;
    return null;
  });
  used.mockImplementationOnce(() => {
    modeAtClose = desktopMode;
  });
  fireEvent.click(screen.getByText("Passphrase"));
  await advance(50);
  fireEvent.click(screen.getByText("Use"));
  await advance(0);
  expect(used).not.toHaveBeenCalled();
  await advance(10);
  expect(used).toHaveBeenCalledWith("new");
  expect(modeAtClose).toBe("passphrase");
  expect(backend.generatorHistoryAdd).toHaveBeenCalledWith("new");
  expect(screen.queryByLabelText("Generated value")).toBeNull();
  expect(backend.generatorSetDefaults).toHaveBeenCalledWith(
    expect.objectContaining({ mode: "passphrase" }),
  );
  await advance(500);
  expect(backend.generatorSetDefaults).toHaveBeenCalledTimes(1);
});

it("never copies or uses the old password while generating a passphrase", async () => {
  fireEvent.click(screen.getByText("Passphrase"));
  fireEvent.click(screen.getByText("Copy"));
  fireEvent.click(screen.getByText("Use"));
  expect(backend.clipboardCopy).not.toHaveBeenCalled();
  expect(used).not.toHaveBeenCalled();
  expect(backend.generatorHistoryAdd).not.toHaveBeenCalled();
  expect(screen.getByLabelText("Generated value").textContent).toBe("");
  await advance(50);
  fireEvent.click(screen.getByText("Copy"));
  expect(backend.clipboardCopy).toHaveBeenCalledWith("new");
  await advance(0);
  expect(backend.generatorSetDefaults).toHaveBeenCalledWith(
    expect.objectContaining({ mode: "passphrase" }),
  );
});

it("keeps the last successful settings and ignores a late result after a generation error", async () => {
  fireEvent.click(screen.getByText("Passphrase"));
  vi.mocked(backend.generatorPassphrase).mockRejectedValueOnce(new BackendError("invalid_input"));
  fireEvent.click(screen.getByText("Regenerate"));
  await advance(500);
  expect(screen.getByRole("alert")).toBeTruthy();
  expect(screen.getByLabelText("Generated value").textContent).toBe("");
  fireEvent.click(screen.getByText("Copy"));
  fireEvent.click(screen.getByText("Use"));
  expect(backend.clipboardCopy).not.toHaveBeenCalled();
  expect(used).not.toHaveBeenCalled();
  expect(backend.generatorHistoryAdd).not.toHaveBeenCalled();
  expect(backend.generatorSetDefaults).toHaveBeenCalledTimes(1);
  expect(backend.generatorSetDefaults).toHaveBeenCalledWith(
    expect.objectContaining({ mode: "password" }),
  );
});

it("coalesces slider steps for 500 ms and skips unchanged defaults on regenerate", async () => {
  for (const length of [21, 22, 23]) {
    act(() => useGeneratorOptions.getState().setPassword({ length }));
    await advance(100);
  }
  await advance(399);
  expect(backend.generatorSetDefaults).not.toHaveBeenCalled();
  await advance(1);
  expect(backend.generatorSetDefaults).toHaveBeenCalledWith(
    expect.objectContaining({ password: expect.objectContaining({ length: 23 }) }),
  );
  fireEvent.click(screen.getByText("Regenerate"));
  await advance(500);
  expect(backend.generatorSetDefaults).toHaveBeenCalledTimes(1);
});

it("flushes the last generated choices on close without Use", async () => {
  fireEvent.click(screen.getByText("Passphrase"));
  await advance(50);
  fireEvent.click(screen.getByText("Close"));
  await advance(0);
  expect(backend.generatorSetDefaults).toHaveBeenCalledWith(
    expect.objectContaining({ mode: "passphrase" }),
  );
  expect(backend.generatorHistoryAdd).not.toHaveBeenCalled();
});

it("orders saves and cancels Use if the output changes before the desktop replies", async () => {
  let finish!: () => void;
  vi.mocked(backend.generatorSetDefaults).mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        finish = () => resolve(null);
      }),
  );
  await advance(500);
  fireEvent.click(screen.getByText("Passphrase"));
  await advance(50);
  fireEvent.click(screen.getByText("Use"));
  await advance(0);
  expect(backend.generatorSetDefaults).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByText("Regenerate"));
  await act(async () => finish());
  expect(backend.generatorSetDefaults).toHaveBeenLastCalledWith(
    expect.objectContaining({ mode: "passphrase" }),
  );
  expect(used).not.toHaveBeenCalled();
  expect(backend.generatorHistoryAdd).not.toHaveBeenCalled();
  await advance(50);
  fireEvent.click(screen.getByText("Use"));
  await advance(0);
  expect(used).toHaveBeenCalledTimes(1);
  expect(backend.generatorSetDefaults).toHaveBeenCalledTimes(2);
});
