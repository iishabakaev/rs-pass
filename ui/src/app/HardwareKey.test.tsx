import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { HardwareKeySetting } from "@/features/hardware-key/components/HardwareKeySetting";
import { createQueryClient } from "@/lib/query-client";
import { LockScreen } from "./LockScreen";

const hardware = vi.hoisted(() => ({
  status: vi.fn(),
  enroll: vi.fn(),
  remove: vi.fn(),
  unlock: vi.fn(),
}));

vi.mock("@/lib/backend", async (load) => {
  const actual = await load<typeof import("@/lib/backend")>();
  const overrides: Partial<typeof actual.backend> = {
    hardwareKeyStatus: hardware.status,
    hardwareKeyEnroll: hardware.enroll,
    hardwareKeyRemove: hardware.remove,
    hardwareKeyUnlock: hardware.unlock,
  };
  return {
    ...actual,
    backend: new Proxy(actual.backend, {
      get: (target, key) => Reflect.get(overrides, key) ?? Reflect.get(target, key),
    }),
  };
});

afterEach(() => {
  cleanup();
  vi.resetAllMocks();
});

const password = "test password";

it("enrolls the selected slot and removes it with a fresh password", async () => {
  hardware.status.mockResolvedValue({ slot: null, stale: false });
  hardware.enroll.mockImplementation(async () => {
    hardware.status.mockResolvedValue({ slot: 1, stale: false });
  });
  hardware.remove.mockImplementation(async () => {
    hardware.status.mockResolvedValue({ slot: null, stale: false });
  });
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <HardwareKeySetting />
      </QueryClientProvider>
    </I18nProvider>,
  );
  fireEvent.change(await screen.findByLabelText("Challenge-response slot"), {
    target: { value: "1" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Add YubiKey" }));
  const add = within(await screen.findByRole("dialog", { name: "Add YubiKey" }));
  fireEvent.change(add.getByLabelText("Master password"), { target: { value: password } });
  fireEvent.click(add.getByRole("button", { name: "Add YubiKey" }));
  await waitFor(() => expect(hardware.enroll).toHaveBeenCalledWith(password, 1));
  fireEvent.click(await screen.findByRole("button", { name: "Remove YubiKey" }));
  const remove = within(await screen.findByRole("dialog", { name: "Remove YubiKey" }));
  expect((remove.getByLabelText("Master password") as HTMLInputElement).value).toBe("");
  fireEvent.change(remove.getByLabelText("Master password"), { target: { value: password } });
  fireEvent.click(remove.getByRole("button", { name: "Remove YubiKey" }));
  await waitFor(() => expect(hardware.remove).toHaveBeenCalledWith(password));
  await screen.findByRole("button", { name: "Add YubiKey" });
});

it("uses the password and YubiKey action and clears the password after failure", async () => {
  hardware.status.mockResolvedValue({ slot: 2, stale: false });
  hardware.unlock.mockRejectedValue(new Error("synthetic key failure"));
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <LockScreen />
      </QueryClientProvider>
    </I18nProvider>,
  );
  const input = await screen.findByLabelText("Master password");
  fireEvent.change(input, { target: { value: password } });
  fireEvent.click(await screen.findByRole("button", { name: "Unlock with YubiKey" }));
  await waitFor(() => expect(hardware.unlock).toHaveBeenCalledWith(password));
  await waitFor(() => expect((input as HTMLInputElement).value).toBe(""));
  expect((screen.getByRole("button", { name: "Unlock" }) as HTMLButtonElement).disabled).toBe(
    false,
  );
});
