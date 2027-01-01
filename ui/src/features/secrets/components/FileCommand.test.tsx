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
  await ready();
}

const program = () =>
  screen.getByRole<HTMLInputElement>("textbox", { name: "File command executable" });
const args = () =>
  screen.getByRole<HTMLTextAreaElement>("textbox", { name: "File command arguments" });
const run = () => fireEvent.click(screen.getByRole("button", { name: "Run with temporary file…" }));
const change = (element: HTMLElement, value: string) =>
  fireEvent.change(element, { target: { value } });
const ready = () =>
  waitFor(() =>
    expect(
      screen.getByRole<HTMLButtonElement>("button", { name: "Run with temporary file…" }).disabled,
    ).toBe(false),
  );

it("requires a file placeholder and serializes scoped offline runs, cancellation and retry", async () => {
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
  change(program(), "/Applications/Команда é/tool");
  change(args(), "literal $HOME; quoted argument");
  run();
  await screen.findByText("Include {} in at least one argument for the temporary file path.");
  expect(transform).not.toHaveBeenCalled();
  change(args(), "--config={}\n\nliteral $HOME; quoted argument\n{}:{}\n");
  change(screen.getByRole("textbox", { name: "Additional encryption recipients" }), "invalid-key");
  change(screen.getByRole("textbox", { name: "Editor executable" }), "/unrelated/editor");
  change(screen.getByRole("textbox", { name: "Command executable" }), "/unrelated/environment");
  onlineManager.setOnline(false);
  const expected = {
    action: "exec_file",
    format: null,
    command: {
      program: "/Applications/Команда é/tool",
      args: ["--config={}", "literal $HOME; quoted argument", "{}:{}"],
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
  fireEvent.click(
    screen.getByRole("switch", { name: "Resolve references on decryption or execution" }),
  );
  fireEvent.click(screen.getByRole("switch", { name: "Allow references to other local vaults" }));
  run();
  await screen.findByText("DESK-SECRETS-APP");
  await ready();
  change(args(), "--config={}\nliteral $HOME; quoted argument\n{}:{}");
  await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  run();
  await waitFor(() => expect(transform).toHaveBeenCalledTimes(3));
  expect(transform.mock.calls.slice(1)).toEqual(
    Array(2).fill(["personal-vault", { ...expected, resolve: true, cross_vault: true }]),
  );
  for (const name of [
    "Run with temporary file…",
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
});

it("allows whole-file execution with the exact argument templates", async () => {
  const transform = vi.spyOn(backend, "secretsTransform").mockResolvedValue(true);
  await panel();
  fireEvent.click(screen.getByRole("combobox", { name: "File format" }));
  const option = await screen.findByRole("option", { name: "Whole file" });
  fireEvent.pointerDown(option);
  fireEvent.click(option, { detail: 1 });
  await waitFor(() => expect(screen.queryByRole("listbox")).toBeNull());
  await ready();
  change(program(), "/usr/bin/trusted");
  change(args(), "--config={}");
  run();
  await screen.findByText("Command completed successfully.");
  expect(transform).toHaveBeenCalledWith("personal-vault", {
    action: "exec_file",
    format: "binary",
    command: { program: "/usr/bin/trusted", args: ["--config={}"] },
    editor: null,
    recipients: "",
    resolve: false,
    cross_vault: false,
  });
});

it("offers Windows temporary-file execution without FIFO", async () => {
  vi.spyOn(navigator, "userAgent", "get").mockReturnValue(
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
  );
  const transform = vi.spyOn(backend, "secretsTransform").mockResolvedValue(true);
  await panel();
  expect(screen.queryByRole("switch", { name: "Use one-read FIFO" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Run through FIFO…" })).toBeNull();
  expect(screen.getByText(/Windows creates a protected ACL/)).toBeTruthy();
  change(program(), "C:\\Program Files\\Trusted\\tool.exe");
  change(args(), "--config={}\nliteral $HOME; {}:{}");
  run();
  await screen.findByText("Command completed successfully.");
  expect(transform).toHaveBeenCalledTimes(1);
  expect(transform).toHaveBeenCalledWith("personal-vault", {
    action: "exec_file",
    format: null,
    command: {
      program: "C:\\Program Files\\Trusted\\tool.exe",
      args: ["--config={}", "literal $HOME; {}:{}"],
    },
    editor: null,
    recipients: "",
    resolve: false,
    cross_vault: false,
  });
});

it("opts into FIFO with scoped literal arguments and locks delivery mode while running", async () => {
  let finish: (completed: boolean) => void = () => {};
  const transform = vi.spyOn(backend, "secretsTransform").mockImplementation(
    () =>
      new Promise<boolean>((resolve) => {
        finish = resolve;
      }),
  );
  await panel();
  const fifo = screen.getByRole("switch", { name: "Use one-read FIFO" });
  expect(fifo.getAttribute("aria-checked")).toBe("false");
  change(program(), "/usr/bin/trusted");
  change(args(), "--config={}\nliteral $HOME; {}:{}");
  fireEvent.click(fifo);
  expect(fifo.getAttribute("aria-checked")).toBe("true");
  expect(screen.getByText(/No regular plaintext file/)).toBeTruthy();
  fireEvent.click(
    screen.getByRole("switch", { name: "Resolve references on decryption or execution" }),
  );
  fireEvent.click(screen.getByRole("switch", { name: "Allow references to other local vaults" }));
  change(screen.getByRole("textbox", { name: "Additional encryption recipients" }), "invalid-key");
  change(screen.getByRole("textbox", { name: "Editor executable" }), "/unrelated/editor");
  fireEvent.click(screen.getByRole("button", { name: "Run through FIFO…" }));
  await waitFor(() =>
    expect(transform).toHaveBeenCalledWith("personal-vault", {
      action: "exec_fifo",
      format: null,
      command: { program: "/usr/bin/trusted", args: ["--config={}", "literal $HOME; {}:{}"] },
      editor: null,
      recipients: "",
      resolve: true,
      cross_vault: true,
    }),
  );
  expect(fifo.getAttribute("aria-disabled")).toBe("true");
  expect(program().disabled).toBe(true);
  expect(
    screen.getByRole<HTMLButtonElement>("button", { name: "Run through FIFO…" }).disabled,
  ).toBe(true);
  fireEvent.click(fifo);
  fireEvent.click(screen.getByRole("button", { name: "Encrypt file…" }));
  expect(transform).toHaveBeenCalledTimes(1);
  finish(true);
  await screen.findByText("Command completed successfully.");
  await waitFor(() => expect(fifo.getAttribute("aria-disabled")).not.toBe("true"));
  fireEvent.click(fifo);
  await ready();
  expect(screen.queryByRole("status")).toBeNull();
  fireEvent.click(fifo);
  cleanup();
  await panel();
  expect(
    screen.getByRole("switch", { name: "Use one-read FIFO" }).getAttribute("aria-checked"),
  ).toBe("false");
  expect(program().value).toBe("");
});

it.each(["android", "ios"] as const)(
  "does not offer temporary-file execution on %s",
  async (platform) => {
    vi.mocked(usePlatform).mockReturnValue(platform);
    vi.spyOn(backend, "vaultList").mockResolvedValue([personal]);
    render(
      <I18nProvider i18n={i18n}>
        <QueryClientProvider client={createQueryClient()}>
          <SecretFilesSettings />
        </QueryClientProvider>
      </I18nProvider>,
    );
    await waitFor(() =>
      expect(
        screen.getByRole<HTMLButtonElement>("button", { name: "Encrypt file…" }).disabled,
      ).toBe(false),
    );
    expect(screen.queryByRole("button", { name: "Run with temporary file…" })).toBeNull();
    expect(screen.queryByRole("textbox", { name: "File command executable" })).toBeNull();
    expect(screen.queryByRole("switch", { name: "Use one-read FIFO" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Run through FIFO…" })).toBeNull();
  },
);
