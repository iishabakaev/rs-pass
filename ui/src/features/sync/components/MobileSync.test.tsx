import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, expect, it, vi } from "vitest";
import { createQueryClient } from "@/lib/query-client";
import { JoinVaultForm } from "./JoinVaultForm";
import { P2pSettingsForm } from "./P2pSettingsForm";

const device = vi.hoisted(() => ({ platform: "android", multicast: false }));
vi.mock("@/lib/platform", async (load) => ({
  ...(await load<typeof import("@/lib/platform")>()),
  usePlatform: () => device.platform,
}));
vi.mock("@/lib/backend", async (load) => {
  const actual = await load<typeof import("@/lib/backend")>();
  return {
    ...actual,
    backend: new Proxy(actual.backend, {
      get(target, key) {
        if (key === "p2pDiscoverySupported") return async () => device.multicast;
        return Reflect.get(target, key);
      },
    }),
  };
});
afterEach(cleanup);

function show(component: ReactNode) {
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>{component}</QueryClientProvider>
    </I18nProvider>,
  );
}

it("joins from a picked folder during Android setup", async () => {
  device.platform = "android";
  const joined = vi.fn();
  show(<JoinVaultForm onJoined={joined} />);
  fireEvent.click(await screen.findByRole("button", { name: "Choose sync folder…" }));
  await screen.findByText(/CloudDocs/);
  fireEvent.change(screen.getByLabelText("Master password"), {
    target: { value: "test password" },
  });
  fireEvent.change(screen.getByLabelText("Secret Key"), { target: { value: "test key" } });
  fireEvent.click(screen.getByRole("button", { name: "Join vault" }));
  await vi.waitFor(() => expect(joined).toHaveBeenCalledOnce());
});

it.each([false, true])("uses the iOS multicast capability %s for Direct setup", async (enabled) => {
  device.platform = "ios";
  device.multicast = enabled;
  const submit = vi.fn();
  show(<P2pSettingsForm pending={false} onSubmit={submit} />);
  const name = "Find devices on the local network";
  if (enabled) fireEvent.click(await screen.findByRole("switch", { name }));
  else expect(screen.queryByRole("switch", { name })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Use direct sync" }));
  expect(submit).toHaveBeenCalledWith({ relay: null, mdns: enabled });
});
