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
  vi.spyOn(backend, "vaultList").mockResolvedValue([
    personal,
    { ...personal, id: "deployment-vault", name: "Deployment", personal: false },
  ]);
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

const program = () => screen.getByRole<HTMLInputElement>("textbox", { name: "Editor executable" });
const args = () => screen.getByRole<HTMLTextAreaElement>("textbox", { name: "Editor arguments" });
const edit = () => fireEvent.click(screen.getByRole("button", { name: "Edit encrypted file…" }));
const change = (element: HTMLElement, value: string) =>
  fireEvent.change(element, { target: { value } });
const ready = () =>
  waitFor(() =>
    expect(
      screen.getByRole<HTMLButtonElement>("button", { name: "Edit encrypted file…" }).disabled,
    ).toBe(false),
  );

it("edits the explicit roster offline with native cancellation, manual retry and serialized actions", async () => {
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
  edit();
  await screen.findByText(
    "Use an absolute executable path without control or invisible characters.",
  );
  expect(transform).not.toHaveBeenCalled();
  for (const invalid of [
    "editor --wait",
    "/Applications/editor\tother",
    ...["\u202e", "\u2066", "\u200b", "\u2028"].map(
      (mark) => `/Applications/Editor${mark}App/editor`,
    ),
  ]) {
    change(program(), invalid);
    edit();
    await screen.findByText(
      "Use an absolute executable path without control or invisible characters.",
    );
    expect(transform).not.toHaveBeenCalled();
  }
  change(program(), "/Applications/Редактор é/editor");
  for (const mark of ["\u202e", "\u2066", "\u200b", "\u2028"]) {
    change(args(), `--wait\nprofile${mark}other`);
    edit();
    await screen.findByText(
      "Use one literal argument per line, without control or invisible characters.",
    );
    expect(transform).not.toHaveBeenCalled();
  }
  change(args(), Array(17).fill("--wait").join("\n"));
  edit();
  await screen.findByText("Use at most 16 arguments and 4096 UTF-8 bytes in total.");
  expect(transform).not.toHaveBeenCalled();
  change(args(), "é".repeat(2050));
  edit();
  await screen.findByText("Use at most 16 arguments and 4096 UTF-8 bytes in total.");
  expect(transform).not.toHaveBeenCalled();
  change(args(), "--wait\n\nprofile with spaces\n$HOME;literal\n");
  const keys = "rspk1-trusted-user-key\nrspk1-trusted-service-key";
  const recipients = () =>
    screen.getByRole<HTMLTextAreaElement>("textbox", { name: "Additional encryption recipients" });
  change(recipients(), keys);
  fireEvent.click(
    screen.getByRole("switch", { name: "Resolve references on decryption or execution" }),
  );
  fireEvent.click(screen.getByRole("switch", { name: "Allow references to other local vaults" }));
  fireEvent.click(screen.getByRole("combobox", { name: "Vault" }));
  const option = await screen.findByRole("option", { name: "Deployment" });
  fireEvent.pointerDown(option);
  fireEvent.click(option, { detail: 1 });
  await waitFor(() => expect(screen.queryByRole("listbox")).toBeNull());
  onlineManager.setOnline(false);
  const expected = {
    action: "edit",
    command: null,
    format: null,
    editor: {
      program: "/Applications/Редактор é/editor",
      args: ["--wait", "profile with spaces", "$HOME;literal"],
    },
    recipients: keys,
    resolve: false,
    cross_vault: false,
  };
  edit();
  await waitFor(() => expect(transform).toHaveBeenLastCalledWith("deployment-vault", expected));
  await ready();
  expect(screen.queryByRole("status")).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();
  edit();
  await screen.findByText("DESK-SECRETS-APP");
  await ready();
  expect(transform).toHaveBeenCalledTimes(2);
  change(args(), "--wait\nprofile with spaces\n$HOME;literal");
  await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  edit();
  await waitFor(() => expect(transform).toHaveBeenCalledTimes(3));
  for (const name of [
    "Encrypt file…",
    "Decrypt file…",
    "Rotate file key…",
    "Replace recipients…",
    "Import Ansible Vault…",
    "Edit encrypted file…",
  ]) {
    expect(screen.getByRole<HTMLButtonElement>("button", { name }).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name }));
  }
  expect(transform).toHaveBeenCalledTimes(3);
  expect(program().disabled).toBe(true);
  expect(args().disabled).toBe(true);
  expect(recipients().disabled).toBe(true);
  expect(screen.getByRole<HTMLButtonElement>("combobox", { name: "Vault" }).disabled).toBe(true);
  finish(true);
  await screen.findByText("Edited encrypted file saved.");
  expect(transform.mock.calls.slice(0, 3)).toEqual(Array(3).fill(["deployment-vault", expected]));
  await ready();
  fireEvent.click(screen.getByRole("button", { name: "Encrypt file…" }));
  await waitFor(() =>
    expect(transform).toHaveBeenLastCalledWith("deployment-vault", {
      action: "encrypt",
      format: null,
      editor: null,
      command: null,
      recipients: keys,
      resolve: false,
      cross_vault: false,
    }),
  );
  cleanup();
  onlineManager.setOnline(true);
  await panel();
  expect(program().value).toBe("");
  expect(args().value).toBe("");
  expect(recipients().value).toBe("");
});

it.each(["android", "ios"] as const)("does not offer external editor on %s", async (platform) => {
  vi.mocked(usePlatform).mockReturnValue(platform);
  await panel();
  expect(screen.queryByRole("button", { name: "Edit encrypted file…" })).toBeNull();
  expect(screen.queryByRole("textbox", { name: "Editor executable" })).toBeNull();
});
