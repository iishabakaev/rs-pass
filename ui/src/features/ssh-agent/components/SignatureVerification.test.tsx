import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { SshAgentStatus } from "@/lib/backend";
import { backend } from "@/lib/backend";
import { createMockBackend } from "@/lib/mock/backend";
import { createQueryClient } from "@/lib/query-client";
import { sshAgentStatusKey } from "../api/ssh-agent";
import { SignatureVerification } from "./SignatureVerification";

vi.mock("@/lib/backend", async (original) => ({
  ...(await original<typeof import("@/lib/backend")>()),
  backend: { sshAgentSetVerification: vi.fn() },
}));

afterEach(cleanup);

it("requires the master password and caches only the updated signing policy", async () => {
  const vault = createMockBackend();
  const password = "test-only-master-password";
  await vault.vaultCreate(password);
  vi.mocked(backend.sshAgentSetVerification).mockImplementation(vault.sshAgentSetVerification);
  const client = createQueryClient();
  const status = await vault.sshAgentSetEnabled(true);
  client.setQueryData(sshAgentStatusKey, status);
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <SignatureVerification status={status} />
      </QueryClientProvider>
    </I18nProvider>,
  );
  fireEvent.click(screen.getByRole("switch"));
  const submit = screen.getByRole<HTMLButtonElement>("button", { name: "Turn on" });
  const field = screen.getByLabelText("Master password");
  expect(submit.disabled).toBe(true);
  fireEvent.change(field, { target: { value: "incorrect" } });
  fireEvent.click(submit);
  await screen.findByRole("alert");
  expect(client.getQueryData<SshAgentStatus>(sshAgentStatusKey)?.verification_required).toBe(false);
  fireEvent.change(field, { target: { value: password } });
  fireEvent.click(submit);
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(client.getQueryData<SshAgentStatus>(sshAgentStatusKey)?.verification_required).toBe(true);
  expect(client.getMutationCache().getAll()).toHaveLength(0);
  expect(JSON.stringify(client.getQueryData(sshAgentStatusKey))).not.toContain(password);
});
