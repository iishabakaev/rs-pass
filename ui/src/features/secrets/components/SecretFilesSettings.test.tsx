import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { onlineManager, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { BackendError, backend, type VaultSummary } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { SecretFilesSettings } from "./SecretFilesSettings";

vi.mock("@/lib/platform", () => ({ usePlatform: () => "desktop" }));

vi.mock("@/lib/backend", async (original) => ({
  ...(await original<typeof import("@/lib/backend")>()),
  backend: { secretsTransform: vi.fn(), vaultList: vi.fn() },
}));

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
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
    {
      ...personal,
      id: "viewer-vault",
      name: "Team",
      personal: false,
      role: "viewer",
      shared: true,
    },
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

async function select(label: string, name: string) {
  fireEvent.click(screen.getByRole("combobox", { name: label }));
  const option = await screen.findByRole("option", { name });
  fireEvent.pointerDown(option);
  fireEvent.click(option, { detail: 1 });
  await waitFor(() => expect(screen.queryByRole("listbox")).toBeNull());
}

it("runs offline for a chosen viewer vault and whole-file format, with serialized native actions", async () => {
  let finish: (saved: boolean) => void = () => {};
  const transform = vi.spyOn(backend, "secretsTransform").mockImplementation(
    () =>
      new Promise<boolean>((resolve) => {
        finish = resolve;
      }),
  );
  await panel();
  await select("Vault", "Team (shared)");
  await select("File format", "Whole file");
  onlineManager.setOnline(false);
  fireEvent.click(screen.getByRole("button", { name: "Encrypt file…" }));
  await waitFor(() =>
    expect(transform).toHaveBeenCalledWith("viewer-vault", {
      format: "binary",
      action: "encrypt",
      recipients: "",
      resolve: false,
      cross_vault: false,
      editor: null,
      command: null,
    }),
  );
  for (const name of [
    "Encrypt file…",
    "Decrypt file…",
    "Rotate file key…",
    "Import Ansible Vault…",
    "Replace recipients…",
  ]) {
    expect(screen.getByRole<HTMLButtonElement>("button", { name }).disabled).toBe(true);
  }
  for (const name of ["Vault", "File format"]) {
    expect(screen.getByRole<HTMLButtonElement>("combobox", { name }).disabled).toBe(true);
  }
  expect(
    screen.getByRole<HTMLTextAreaElement>("textbox", { name: "Additional encryption recipients" })
      .disabled,
  ).toBe(true);
  expect(
    screen
      .getByRole("switch", { name: "Resolve references on decryption or execution" })
      .getAttribute("aria-disabled"),
  ).toBe("true");
  expect(
    screen
      .getByRole("switch", { name: "Allow references to other local vaults" })
      .getAttribute("aria-disabled"),
  ).toBe("true");
  fireEvent.click(screen.getByRole("button", { name: "Decrypt file…" }));
  expect(transform).toHaveBeenCalledOnce();
  finish(true);
  await screen.findByText("Encrypted file saved.");
  await select("File format", "Detect from source name");
  expect(screen.queryByRole("status")).toBeNull();
});

it("imports offline without recipients or reference resolution, with cancellation and a distinct saved outcome", async () => {
  let finish: (saved: boolean) => void = () => {};
  const transform = vi
    .spyOn(backend, "secretsTransform")
    .mockResolvedValueOnce(false)
    .mockRejectedValueOnce(new BackendError("secret_file_failed", "DESK-SECRETS-INTEGRITY"))
    .mockImplementationOnce(
      () =>
        new Promise<boolean>((resolve) => {
          finish = resolve;
        }),
    );
  await panel();
  await select("Vault", "Team (shared)");
  fireEvent.change(screen.getByRole("textbox", { name: "Additional encryption recipients" }), {
    target: { value: "rspk1-unused-public-key" },
  });
  fireEvent.click(
    screen.getByRole("switch", { name: "Resolve references on decryption or execution" }),
  );
  fireEvent.click(screen.getByRole("switch", { name: "Allow references to other local vaults" }));
  onlineManager.setOnline(false);
  const run = () => fireEvent.click(screen.getByRole("button", { name: "Import Ansible Vault…" }));
  const ready = () =>
    waitFor(() =>
      expect(
        screen.getByRole<HTMLButtonElement>("button", { name: "Import Ansible Vault…" }).disabled,
      ).toBe(false),
    );
  run();
  await waitFor(() => expect(transform).toHaveBeenCalledTimes(1));
  await ready();
  expect(screen.queryByRole("status")).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();
  run();
  await screen.findByText("DESK-SECRETS-INTEGRITY");
  await ready();
  await select("File format", "YAML");
  run();
  await waitFor(() => expect(transform).toHaveBeenCalledTimes(3));
  for (const name of [
    "Encrypt file…",
    "Decrypt file…",
    "Rotate file key…",
    "Import Ansible Vault…",
    "Replace recipients…",
  ]) {
    expect(screen.getByRole<HTMLButtonElement>("button", { name }).disabled).toBe(true);
  }
  fireEvent.click(screen.getByRole("button", { name: "Encrypt file…" }));
  expect(transform).toHaveBeenCalledTimes(3);
  finish(true);
  await screen.findByText("Imported encrypted file saved.");
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.queryByText("Decrypted file saved.")).toBeNull();
  expect(transform.mock.calls).toEqual([
    [
      "viewer-vault",
      {
        format: null,
        action: "import_ansible",
        recipients: "",
        resolve: false,
        cross_vault: false,
        editor: null,
        command: null,
      },
    ],
    [
      "viewer-vault",
      {
        format: null,
        action: "import_ansible",
        recipients: "",
        resolve: false,
        cross_vault: false,
        editor: null,
        command: null,
      },
    ],
    [
      "viewer-vault",
      {
        format: "yaml",
        action: "import_ansible",
        recipients: "",
        resolve: false,
        cross_vault: false,
        editor: null,
        command: null,
      },
    ],
  ]);
});

it("replaces the explicit roster offline without resolving references, with cancellation and retry", async () => {
  let finish: (saved: boolean) => void = () => {};
  const transform = vi
    .spyOn(backend, "secretsTransform")
    .mockResolvedValueOnce(false)
    .mockRejectedValueOnce(new BackendError("secret_file_failed", "DESK-SECRETS-INTEGRITY"))
    .mockImplementationOnce(
      () =>
        new Promise<boolean>((resolve) => {
          finish = resolve;
        }),
    )
    .mockResolvedValueOnce(true);
  await panel();
  await select("Vault", "Team (shared)");
  await select("File format", "YAML");
  const keys = "rspk1-trusted-user-key\nrspk1-trusted-service-key";
  const recipients = () =>
    screen.getByRole<HTMLTextAreaElement>("textbox", { name: "Additional encryption recipients" });
  fireEvent.change(recipients(), { target: { value: keys } });
  fireEvent.click(
    screen.getByRole("switch", { name: "Resolve references on decryption or execution" }),
  );
  fireEvent.click(screen.getByRole("switch", { name: "Allow references to other local vaults" }));
  onlineManager.setOnline(false);
  const replace = () =>
    fireEvent.click(screen.getByRole("button", { name: "Replace recipients…" }));
  const ready = () =>
    waitFor(() =>
      expect(
        screen.getByRole<HTMLButtonElement>("button", { name: "Replace recipients…" }).disabled,
      ).toBe(false),
    );
  replace();
  await waitFor(() => expect(transform).toHaveBeenCalledTimes(1));
  await ready();
  expect(screen.queryByRole("status")).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();
  replace();
  await screen.findByText("DESK-SECRETS-INTEGRITY");
  await ready();
  replace();
  await waitFor(() => expect(transform).toHaveBeenCalledTimes(3));
  for (const name of [
    "Encrypt file…",
    "Decrypt file…",
    "Rotate file key…",
    "Import Ansible Vault…",
    "Replace recipients…",
  ]) {
    expect(screen.getByRole<HTMLButtonElement>("button", { name }).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name }));
  }
  expect(transform).toHaveBeenCalledTimes(3);
  expect(recipients().disabled).toBe(true);
  for (const name of ["Vault", "File format"]) {
    expect(screen.getByRole<HTMLButtonElement>("combobox", { name }).disabled).toBe(true);
  }
  finish(true);
  await screen.findByText("File with replaced recipients saved.");
  expect(screen.queryByRole("alert")).toBeNull();
  expect(transform.mock.calls).toEqual(
    Array(3).fill([
      "viewer-vault",
      {
        format: "yaml",
        action: "replace_recipients",
        recipients: keys,
        resolve: false,
        cross_vault: false,
        editor: null,
        command: null,
      },
    ]),
  );
  fireEvent.change(recipients(), { target: { value: "" } });
  expect(screen.queryByRole("status")).toBeNull();
  replace();
  await waitFor(() =>
    expect(transform).toHaveBeenLastCalledWith("viewer-vault", {
      format: "yaml",
      action: "replace_recipients",
      recipients: "",
      resolve: false,
      cross_vault: false,
      editor: null,
      command: null,
    }),
  );
});

it("keeps cancellation silent, shows failure, then allows a successful decrypt retry", async () => {
  const transform = vi
    .spyOn(backend, "secretsTransform")
    .mockResolvedValueOnce(false)
    .mockRejectedValueOnce(new BackendError("file_exists", "DESK-SECRETS-IO-EXISTS"))
    .mockResolvedValueOnce(true);
  await panel();
  expect(
    screen.getByText("Decryption saves a plaintext file. Keep it in a private location."),
  ).toBeTruthy();
  const decrypt = () => fireEvent.click(screen.getByRole("button", { name: "Decrypt file…" }));
  const ready = () =>
    waitFor(() =>
      expect(
        screen.getByRole<HTMLButtonElement>("button", { name: "Decrypt file…" }).disabled,
      ).toBe(false),
    );
  decrypt();
  await waitFor(() => expect(transform).toHaveBeenCalledTimes(1));
  await ready();
  expect(screen.queryByRole("status")).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();
  decrypt();
  await screen.findByText("DESK-SECRETS-IO-EXISTS");
  await ready();
  await select("File format", "JSON");
  expect(screen.queryByRole("alert")).toBeNull();
  decrypt();
  await screen.findByText("Decrypted file saved.");
  expect(transform.mock.calls).toEqual([
    [
      "personal-vault",
      {
        format: null,
        action: "decrypt",
        recipients: "",
        resolve: false,
        cross_vault: false,
        editor: null,
        command: null,
      },
    ],
    [
      "personal-vault",
      {
        format: null,
        action: "decrypt",
        recipients: "",
        resolve: false,
        cross_vault: false,
        editor: null,
        command: null,
      },
    ],
    [
      "personal-vault",
      {
        format: "json",
        action: "decrypt",
        recipients: "",
        resolve: false,
        cross_vault: false,
        editor: null,
        command: null,
      },
    ],
  ]);
});

it("rotates the complete explicit roster offline with silent cancellation and manual retry", async () => {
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
    );
  await panel();
  await select("Vault", "Team (shared)");
  await select("File format", "Whole file");
  const keys = "rspk1-trusted-user-key\nrspk1-trusted-service-key";
  fireEvent.change(screen.getByRole("textbox", { name: "Additional encryption recipients" }), {
    target: { value: keys },
  });
  fireEvent.click(
    screen.getByRole("switch", { name: "Resolve references on decryption or execution" }),
  );
  fireEvent.click(screen.getByRole("switch", { name: "Allow references to other local vaults" }));
  onlineManager.setOnline(false);
  const rotate = () => fireEvent.click(screen.getByRole("button", { name: "Rotate file key…" }));
  const ready = () =>
    waitFor(() =>
      expect(
        screen.getByRole<HTMLButtonElement>("button", { name: "Rotate file key…" }).disabled,
      ).toBe(false),
    );
  rotate();
  await waitFor(() => expect(transform).toHaveBeenCalledTimes(1));
  await ready();
  expect(screen.queryByRole("status")).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();
  rotate();
  await screen.findByText("DESK-SECRETS-APP");
  await ready();
  expect(transform).toHaveBeenCalledTimes(2);
  rotate();
  await waitFor(() => expect(transform).toHaveBeenCalledTimes(3));
  for (const name of [
    "Encrypt file…",
    "Decrypt file…",
    "Rotate file key…",
    "Import Ansible Vault…",
    "Replace recipients…",
  ]) {
    expect(screen.getByRole<HTMLButtonElement>("button", { name }).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name }));
  }
  expect(transform).toHaveBeenCalledTimes(3);
  expect(
    screen.getByRole<HTMLTextAreaElement>("textbox", { name: "Additional encryption recipients" })
      .disabled,
  ).toBe(true);
  finish(true);
  await screen.findByText("Rotated file saved.");
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.queryByText("Encrypted file saved.")).toBeNull();
  expect(screen.queryByText("Decrypted file saved.")).toBeNull();
  expect(transform.mock.calls).toEqual(
    Array(3).fill([
      "viewer-vault",
      {
        format: "binary",
        action: "rotate",
        recipients: keys,
        resolve: false,
        cross_vault: false,
        editor: null,
        command: null,
      },
    ]),
  );
});

it("uses public keys for encryption, rotation and replacement while decryption ignores them", async () => {
  const transform = vi.spyOn(backend, "secretsTransform").mockResolvedValue(true);
  await panel();
  const keys = "  rspk1-public-user-key  \n\nrspk1-public-service-key\n";
  fireEvent.change(screen.getByRole("textbox", { name: "Additional encryption recipients" }), {
    target: { value: keys },
  });
  for (const [name, action] of [
    ["Encrypt file…", "encrypt"],
    ["Replace recipients…", "replace_recipients"],
    ["Decrypt file…", "decrypt"],
    ["Rotate file key…", "rotate"],
  ]) {
    fireEvent.click(screen.getByRole("button", { name }));
    await waitFor(() =>
      expect(transform).toHaveBeenLastCalledWith("personal-vault", {
        format: null,
        action,
        recipients: action === "decrypt" ? "" : keys,
        resolve: false,
        cross_vault: false,
        editor: null,
        command: null,
      }),
    );
    await waitFor(() =>
      expect(screen.getByRole<HTMLButtonElement>("button", { name }).disabled).toBe(false),
    );
  }
  fireEvent.change(screen.getByRole("textbox", { name: "Additional encryption recipients" }), {
    target: { value: "invalid" },
  });
  expect(screen.queryByRole("status")).toBeNull();
  cleanup();
  await panel();
  expect(
    screen.getByRole<HTMLTextAreaElement>("textbox", { name: "Additional encryption recipients" })
      .value,
  ).toBe("");
});

it("opts into local reference resolution only for decryption and resets it when the panel closes", async () => {
  const transform = vi.spyOn(backend, "secretsTransform").mockResolvedValue(true);
  await panel();
  const toggle = () =>
    screen.getByRole("switch", { name: "Resolve references on decryption or execution" });
  expect(toggle().getAttribute("aria-checked")).toBe("false");
  fireEvent.click(toggle());
  for (const [name, action] of [
    ["Decrypt file…", "decrypt"],
    ["Encrypt file…", "encrypt"],
    ["Rotate file key…", "rotate"],
  ]) {
    fireEvent.click(screen.getByRole("button", { name }));
    await waitFor(() =>
      expect(transform).toHaveBeenLastCalledWith("personal-vault", {
        format: null,
        action,
        recipients: "",
        resolve: action === "decrypt",
        cross_vault: false,
        editor: null,
        command: null,
      }),
    );
    await waitFor(() =>
      expect(screen.getByRole<HTMLButtonElement>("button", { name }).disabled).toBe(false),
    );
  }
  expect(screen.getByRole("status")).toBeTruthy();
  fireEvent.click(toggle());
  expect(screen.queryByRole("status")).toBeNull();
  fireEvent.click(toggle());
  cleanup();
  await panel();
  expect(toggle().getAttribute("aria-checked")).toBe("false");
});

it("requires separate cross-vault consent, scopes it to decryption, and clears it on scope changes", async () => {
  const transform = vi.spyOn(backend, "secretsTransform").mockResolvedValue(false);
  await panel();
  const resolve = () =>
    screen.getByRole("switch", { name: "Resolve references on decryption or execution" });
  const cross = () =>
    screen.getByRole("switch", { name: "Allow references to other local vaults" });
  const ready = () =>
    waitFor(() =>
      expect(
        screen.getByRole<HTMLButtonElement>("button", { name: "Decrypt file…" }).disabled,
      ).toBe(false),
    );
  expect(cross().getAttribute("aria-checked")).toBe("false");
  expect(cross().getAttribute("aria-disabled")).toBe("true");
  fireEvent.click(resolve());
  expect(cross().getAttribute("aria-disabled")).not.toBe("true");
  fireEvent.click(screen.getByRole("button", { name: "Decrypt file…" }));
  await waitFor(() =>
    expect(transform).toHaveBeenLastCalledWith("personal-vault", {
      format: null,
      action: "decrypt",
      recipients: "",
      resolve: true,
      cross_vault: false,
      editor: null,
      command: null,
    }),
  );
  await ready();
  fireEvent.click(cross());
  let finish: (saved: boolean) => void = () => {};
  transform.mockImplementationOnce(
    () =>
      new Promise<boolean>((resolve) => {
        finish = resolve;
      }),
  );
  for (const [name, action] of [
    ["Decrypt file…", "decrypt"],
    ["Encrypt file…", "encrypt"],
    ["Rotate file key…", "rotate"],
  ]) {
    fireEvent.click(screen.getByRole("button", { name }));
    await waitFor(() =>
      expect(transform).toHaveBeenLastCalledWith("personal-vault", {
        format: null,
        action,
        recipients: "",
        resolve: action === "decrypt",
        cross_vault: action === "decrypt",
        editor: null,
        command: null,
      }),
    );
    if (action === "decrypt") {
      expect(cross().getAttribute("aria-disabled")).toBe("true");
      const count = transform.mock.calls.length;
      fireEvent.click(screen.getByRole("button", { name: "Encrypt file…" }));
      expect(transform).toHaveBeenCalledTimes(count);
      finish(false);
    }
    await ready();
  }
  fireEvent.click(resolve());
  expect(cross().getAttribute("aria-checked")).toBe("false");
  expect(cross().getAttribute("aria-disabled")).toBe("true");
  fireEvent.click(resolve());
  expect(cross().getAttribute("aria-checked")).toBe("false");
  fireEvent.click(cross());
  await select("Vault", "Team (shared)");
  expect(cross().getAttribute("aria-checked")).toBe("false");
  fireEvent.click(screen.getByRole("button", { name: "Decrypt file…" }));
  await waitFor(() =>
    expect(transform).toHaveBeenLastCalledWith("viewer-vault", {
      format: null,
      action: "decrypt",
      recipients: "",
      resolve: true,
      cross_vault: false,
      editor: null,
      command: null,
    }),
  );
  await ready();
  fireEvent.click(cross());
  cleanup();
  await panel();
  expect(resolve().getAttribute("aria-checked")).toBe("false");
  expect(cross().getAttribute("aria-checked")).toBe("false");
  expect(cross().getAttribute("aria-disabled")).toBe("true");
});
