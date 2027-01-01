import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { HumanActivityButton } from "./HumanActivityButton";

vi.mock("@/lib/backend", async (load) => ({
  ...(await load<typeof import("@/lib/backend")>()),
  backend: { vaultHumanActivity: vi.fn() },
}));

afterEach(cleanup);

it("shows the verified reporting member and device on a shared vault action", async () => {
  const member = "fixture safety number";
  const device = "fixture device ID";
  vi.mocked(backend.vaultHumanActivity).mockResolvedValue([
    {
      at: "2026-01-02T03:04:05Z",
      item_id: "fixture item ID",
      action: "read",
      source: "mobile_autofill",
      device_id: device,
      member,
    },
  ]);

  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <HumanActivityButton id="shared" name="Work" />
      </QueryClientProvider>
    </I18nProvider>,
  );
  expect(backend.vaultHumanActivity).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Activity" }));
  expect(await screen.findByText(`Member ${member}`)).toBeTruthy();
  expect(screen.getByText(`Device ${device}`)).toBeTruthy();
  expect(screen.getByText("Read · Mobile autofill")).toBeTruthy();
  expect(backend.vaultHumanActivity).toHaveBeenCalledWith("shared");
});
