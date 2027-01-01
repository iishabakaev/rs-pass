import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, expect, it, vi } from "vitest";
import { createMockBackend } from "@/lib/mock/backend";
import { createQueryClient } from "@/lib/query-client";
import { AUTO_PROMPT_COOLDOWN_MS } from "../hooks/auto-prompt";
import { BiometricUnlockScreen } from "./BiometricUnlockScreen";

const backend = vi.hoisted(() => ({ current: undefined as unknown }));
vi.mock("@/lib/backend", async (original) => ({
  ...(await original<typeof import("@/lib/backend")>()),
  backend: new Proxy(
    {},
    { get: (_, name) => (backend.current as Record<string, unknown>)[name as string] },
  ),
}));

const PASSWORD = "correct horse battery";
const mock = createMockBackend();
const unlock = vi.spyOn(mock, "biometricUnlock");
backend.current = mock;

beforeAll(async () => {
  vi.spyOn(document, "hasFocus").mockReturnValue(true);
  await mock.vaultCreate(PASSWORD);
  await mock.biometricEnable(PASSWORD);
  await mock.vaultLock();
});
afterEach(cleanup);

function renderScreen(onUnlocked: () => void) {
  return render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <BiometricUnlockScreen method="face_id" onUnlocked={onUnlocked} onUsePassword={() => {}} />
      </QueryClientProvider>
    </I18nProvider>,
  );
}

function setVisibility(state: DocumentVisibilityState) {
  Object.defineProperty(document, "visibilityState", { value: state, configurable: true });
  document.dispatchEvent(new Event("visibilitychange"));
}

// Device bug: a lock right after a biometric unlock remounted the screen, which asked again,
// and so on without end.
it("asks by itself once per return to the app, not again when shown right after unlocking", async () => {
  const unlocked = vi.fn();
  renderScreen(unlocked);
  await waitFor(() => expect(unlocked).toHaveBeenCalledTimes(1));
  expect(unlock).toHaveBeenCalledTimes(1);

  // Locked again at once: the screen comes back but does not prompt.
  cleanup();
  await mock.vaultLock();
  renderScreen(unlocked);
  window.dispatchEvent(new Event("focus"));
  await new Promise((r) => setTimeout(r, 50));
  expect(unlock).toHaveBeenCalledTimes(1);

  // The app went to the background and came back later: one prompt.
  const later = Date.now() + AUTO_PROMPT_COOLDOWN_MS;
  vi.spyOn(Date, "now").mockReturnValue(later);
  setVisibility("hidden");
  setVisibility("visible");
  await waitFor(() => expect(unlock).toHaveBeenCalledTimes(2));
});
