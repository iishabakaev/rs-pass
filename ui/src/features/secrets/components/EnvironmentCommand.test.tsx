import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { onlineManager, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { BackendError, backend, type VaultSummary } from "@/lib/backend";
import { usePlatform } from "@/lib/platform";
import { createQueryClient } from "@/lib/query-client";
import { SecretFilesSettings } from "./SecretFilesSettings";

vi.mock("@/lib/backend", async (original) => ({
  ...(await original<typeof import("@/lib/backend")>()),
  backend: { secretsTransform: vi.fn(), vaultList: vi.fn() },
}));
vi.mock("@/lib/platform", async (original) => ({
  ...(await original<typeof import("@/lib/platform")>()),
  usePlatform: vi.fn(() => "desktop"),
}));

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.mocked(usePlatform).mockReturnValue("desktop");
  onlineManager.setOnline(true);
});

const personal: VaultSummary = {
  id: "personal-vault",
  name: "Personal",
  personal: true,
  items: 0,
  role: "owner",
  shared: false,
  can_leave: false,
  archived: false,
  suggest_while_locked: true,
  can_recreate: false,
};

async function panel() {
  vi.spyOn(backend, "vaultList").mockResolvedValue([personal]);
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <SecretFilesSettings />
      </QueryClientProvider>
    </I18nProvider>,
  );
  await waitFor(() =>
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Encrypt file…" }).disabled).toBe(
      false,
    ),
  );
}

const program = () => screen.getByRole<HTMLInputElement>("textbox", { name: "Command executable" });
const args = () => screen.getByRole<HTMLTextAreaElement>("textbox", { name: "Command arguments" });
const run = () => fireEvent.click(screen.getByRole("button", { name: "Run with environment…" }));
const change = (element: HTMLElement, value: string) =>
  fireEvent.change(element, { target: { value } });
const ready = () =>
  waitFor(() =>
    expect(
      screen.getByRole<HTMLButtonElement>("button", { name: "Run with environment…" }).disabled,
    ).toBe(false),
  );

it("runs an exact offline command only with its own options, consent scope and serialized outcomes", async () => {
  let finish: (saved: boolean) => void = () => {};
  const transform = vi
    .spyOn(backend, "secretsTransform")
    .mockResolvedValueOnce(false)
    .mockRejectedValueOnce(new BackendError("secret_file_failed", "DESK-SECRETS-APP"))
    .mockImplementationOnce(
      () =>
        new Promise<boolean>((resolve) => {
          finish = resolve;
        }),
    )
    .mockResolvedValue(true);
  await panel();
  run();
  await screen.findByText(
    "Use an absolute executable path without control or invisible characters.",
  );
  expect(transform).not.toHaveBeenCalled();
  change(program(), "/Applications/Команда é/tool");
  change(args(), "--literal\n\n$HOME;quoted argument\n");
  change(screen.getByRole("textbox", { name: "Additional encryption recipients" }), "invalid-key");
  change(screen.getByRole("textbox", { name: "Editor executable" }), "/unrelated/editor");
  onlineManager.setOnline(false);
  const expected = {
    action: "exec_env",
    format: null,
    command: {
      program: "/Applications/Команда é/tool",
      args: ["--literal", "$HOME;quoted argument"],
    },
    editor: null,
    recipients: "",
    resolve: false,
    cross_vault: false,
  };
  run();
  await waitFor(() => expect(transform).toHaveBeenLastCalledWith("personal-vault", expected));
  await ready();
  expect(screen.queryByRole("status")).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();
  fireEvent.click(
    screen.getByRole("switch", { name: "Resolve references on decryption or execution" }),
  );
  fireEvent.click(screen.getByRole("switch", { name: "Allow references to other local vaults" }));
  run();
  await screen.findByText("DESK-SECRETS-APP");
  await ready();
  change(args(), "--literal\n$HOME;quoted argument");
  await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  run();
  await waitFor(() => expect(transform).toHaveBeenCalledTimes(3));
  expect(transform.mock.calls.slice(1)).toEqual(
    Array(2).fill(["personal-vault", { ...expected, resolve: true, cross_vault: true }]),
  );
  for (const name of [
    "Run with environment…",
    "Edit encrypted file…",
    "Encrypt file…",
    "Decrypt file…",
    "Rotate file key…",
    "Replace recipients…",
    "Import Ansible Vault…",
  ]) {
    expect(screen.getByRole<HTMLButtonElement>("button", { name }).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name }));
  }
  expect(transform).toHaveBeenCalledTimes(3);
  expect(program().disabled).toBe(true);
  expect(args().disabled).toBe(true);
  expect(screen.getByRole<HTMLButtonElement>("combobox", { name: "Vault" }).disabled).toBe(true);
  finish(true);
  await screen.findByText("Command completed successfully.");
  await ready();
  fireEvent.click(screen.getByRole("button", { name: "Decrypt file…" }));
  await waitFor(() =>
    expect(transform).toHaveBeenLastCalledWith("personal-vault", {
      action: "decrypt",
      format: null,
      command: null,
      editor: null,
      recipients: "",
      resolve: true,
      cross_vault: true,
    }),
  );
  await ready();
  cleanup();
  onlineManager.setOnline(true);
  await panel();
  expect(program().value).toBe("");
  expect(args().value).toBe("");
  expect(
    screen
      .getByRole("switch", { name: "Resolve references on decryption or execution" })
      .getAttribute("aria-checked"),
  ).toBe("false");
});

it("does not offer environment execution for whole-file input", async () => {
  await panel();
  fireEvent.click(screen.getByRole("combobox", { name: "File format" }));
  const option = await screen.findByRole("option", { name: "Whole file" });
  fireEvent.pointerDown(option);
  fireEvent.click(option, { detail: 1 });
  await waitFor(() => expect(screen.queryByRole("listbox")).toBeNull());
  expect(
    screen.getByRole<HTMLButtonElement>("button", { name: "Run with environment…" }).disabled,
  ).toBe(true);
});

it.each(["android", "ios"] as const)(
  "does not offer environment execution on %s",
  async (platform) => {
    vi.mocked(usePlatform).mockReturnValue(platform);
    await panel();
    expect(screen.queryByRole("button", { name: "Run with environment…" })).toBeNull();
    expect(screen.queryByRole("textbox", { name: "Command executable" })).toBeNull();
  },
);
