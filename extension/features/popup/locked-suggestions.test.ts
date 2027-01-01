import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { DesktopEventMessage } from "@/lib/bridge/internal";
import type { Result, Suggestion } from "@/lib/bridge/protocol";
import { diagnosticText } from "@/lib/diagnostics";
import { itemsKey, statusKey, useItems, useStatus } from "./api/bridge-queries";
import { PopupApp } from "./components/PopupApp";
import { SafariVaultView } from "./components/SafariVaultView";
import { useDesktopEvents } from "./hooks/useDesktopEvents";
import { useItemActions } from "./hooks/useItemActions";

const fake = vi.hoisted(() => ({
  call: vi.fn(),
  listener: undefined as undefined | ((msg: unknown) => void),
}));
vi.mock("@/lib/bridge/call", () => ({ callBridge: fake.call }));
vi.mock("wxt/browser", () => ({
  browser: {
    runtime: {
      onMessage: {
        addListener: (listener: typeof fake.listener) => (fake.listener = listener),
        removeListener: () => {},
      },
    },
  },
}));

const login: Suggestion = {
  id: "bank",
  title: "Bank",
  username: "alice",
  kind: "login",
  has_password: false,
  has_totp: false,
  match: "host",
};
let root: Root;
let client: QueryClient;
let container: HTMLDivElement;
let desktopUnlocked = false;
let desktopPaired = true;

beforeEach(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
  vi.useFakeTimers();
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  desktopUnlocked = false;
  desktopPaired = true;
  fake.call.mockReset();
  fake.call.mockImplementation(async (method: string) => {
    if (method === "status")
      return { ok: true, result: { version: 2, paired: desktopPaired, unlocked: desktopUnlocked } };
    if (method === "suggest")
      return { ok: true, result: { unlocked: desktopUnlocked, items: [login] } };
    if (method === "search") return { ok: true, result: { items: [login] } };
    if (method === "fill") return { ok: true, result: { filled: true } };
    return { ok: true, result: null };
  });
});

afterEach(async () => {
  await act(async () => root.unmount());
  client.clear();
  container.remove();
  vi.useRealTimers();
});

async function render(child: ReturnType<typeof createElement>) {
  await act(async () => {
    root.render(
      createElement(I18nProvider, { i18n }, createElement(QueryClientProvider, { client }, child)),
    );
  });
  await settle();
}

async function settle() {
  for (let i = 0; i < 3; i++)
    await act(async () => {
      await vi.runOnlyPendingTimersAsync();
    });
}

async function emit(event: DesktopEventMessage["event"]) {
  await act(async () => {
    fake.listener?.({ type: "desktop-event", event });
  });
  await settle();
}

it.each([
  ["reauth_required", true],
  ["locked", false],
] as const)("iOS Safari fill handles %s without asking for a password", async (code, guidance) => {
  await render(createElement(SafariVaultView));
  fake.call.mockResolvedValueOnce({ ok: false, error: code });
  const fill = [...container.querySelectorAll("button")].find((button) =>
    button.textContent?.includes("Bank"),
  );
  expect(fill).toBeDefined();
  await act(async () => fill?.click());
  await settle();
  expect(fake.call.mock.calls.map(([method]) => method)).toEqual(["suggest", "fill"]);
  expect(container.querySelector('input[type="password"]')).toBeNull();
  expect(container.textContent?.includes("enable biometric unlock or copy the login")).toBe(
    guidance,
  );
});

describe("locked popup suggestions", () => {
  it("shows the report's failure code after fill without rendering supplied error text", async () => {
    desktopUnlocked = true;
    await render(createElement(PopupApp));
    fake.call.mockResolvedValueOnce({
      ok: false,
      error: "timeout",
      message: "private-password https://private.test/path",
    });
    const fill = [...container.querySelectorAll("button")].find(
      (button) => button.textContent === "Fill",
    );
    await act(async () => fill?.click());
    await settle();
    expect(container.textContent).toContain("[EXT-FILL-BRIDGE-TIMEOUT]");
    expect(container.textContent).not.toContain("private");
    const report = diagnosticText({
      version: "1.2.3",
      entries: [{ at: 1, event: "request_failed", method: "fill", code: "timeout" }],
    });
    expect(report).toContain("[EXT-FILL-BRIDGE-TIMEOUT]");
    fake.call.mockResolvedValueOnce({ ok: true, result: null });
    const generate = [...container.querySelectorAll("button")].find(
      (button) => button.textContent === "Generate and copy password",
    );
    await act(async () => generate?.click());
    await settle();
    expect(container.textContent).toContain("Strong password copied.");
    expect(container.textContent).not.toContain("[EXT-FILL-BRIDGE-TIMEOUT]");
  });

  it("shows the connection code from a host disconnect in the popup", async () => {
    fake.call.mockResolvedValueOnce({ ok: false, error: "host_missing" });
    await render(createElement(PopupApp));
    expect(container.textContent).toContain("EXT-CONNECT-HOST-MISSING");
    expect(
      diagnosticText({
        version: "1.2.3",
        entries: [{ at: 1, event: "disconnected", method: null, code: "host_missing" }],
      }),
    ).toContain("[EXT-CONNECT-HOST-MISSING]");
  });

  it("shows metadata with an unlock action, requests no secrets, and refreshes on unlock", async () => {
    await render(createElement(PopupApp));
    expect(container.textContent).toContain("Bank");
    expect(container.textContent).toContain("alice");
    expect(container.textContent).not.toContain("EXT-");
    const unlock = [...container.querySelectorAll("button")].find(
      (button) => button.textContent === "Unlock to fill",
    );
    expect(unlock).toBeDefined();
    expect(container.querySelector('[aria-label="Copy from Bank"]')).toBeNull();
    await act(async () => unlock?.click());
    expect(fake.call).toHaveBeenCalledWith("open_app");
    expect(
      fake.call.mock.calls.some(
        ([method]) => method === "fill" || method === "copy" || method === "consume_hotp",
      ),
    ).toBe(false);

    desktopUnlocked = true;
    await emit("unlocked");
    expect(container.textContent).not.toContain("Unlock to fill");
    expect(
      [...container.querySelectorAll("button")].some((button) => button.textContent === "Fill"),
    ).toBe(true);
    expect(fake.call.mock.calls.filter(([method]) => method === "suggest").length).toBeGreaterThan(
      1,
    );
    expect(
      fake.call.mock.calls.some(
        ([method]) => method === "fill" || method === "copy" || method === "consume_hotp",
      ),
    ).toBe(false);
    const close = vi.spyOn(window, "close").mockImplementation(() => {});
    const fill = [...container.querySelectorAll("button")].find(
      (button) => button.textContent === "Fill",
    );
    await act(async () => fill?.click());
    expect(fake.call).toHaveBeenCalledWith("fill", { id: login.id });
    expect(close).toHaveBeenCalledOnce();
    close.mockRestore();
  });

  it.each(["locked", "unlocked", "not_paired"] as const)(
    "cancels old search results and rejects old row actions after %s",
    async (event) => {
      const pending = Promise.withResolvers<unknown>();
      const source = { label: "Custom OTP" };
      const snapshot: Result<"suggest"> = {
        unlocked: true,
        items: [{ ...login, has_hotp: true, custom_hotps: [{ label: "Custom OTP", source }] }],
      };
      client.setQueryData(statusKey, { version: 2, paired: true, unlocked: true });
      client.setQueryDefaults(statusKey, { staleTime: Infinity });
      client.setQueryData([...itemsKey, true, ""], snapshot);
      const cached = client.getQueryData<Result<"suggest">>([...itemsKey, true, ""]);
      let actions: ReturnType<typeof useItemActions> | undefined;
      fake.call.mockReturnValueOnce(pending.promise);
      function ResultsProbe({ unlocked }: { unlocked: boolean }) {
        useItems("bank", unlocked);
        actions = useItemActions("", unlocked, vi.fn(), cached);
        return null;
      }
      function Probe() {
        useDesktopEvents();
        const status = useStatus();
        return status.data?.paired
          ? createElement(ResultsProbe, { unlocked: status.data.unlocked })
          : null;
      }
      await render(createElement(Probe));
      const staleActions = actions;
      desktopUnlocked = event === "unlocked";
      desktopPaired = event !== "not_paired";
      await emit(event);
      await act(async () => {
        staleActions?.onFill(login.id);
        staleActions?.onCopy(login.id, "username");
        void staleActions?.onConsumeHotp(login.id);
        void staleActions?.onConsumeHotp(login.id, source);
        pending.resolve({ ok: true, result: { items: [{ ...login, title: "Stale" }] } });
      });
      await settle();
      expect(JSON.stringify(client.getQueriesData({ queryKey: itemsKey }))).not.toContain("Stale");
      expect(
        fake.call.mock.calls.some(
          ([method]) =>
            method === "fill" ||
            method === "copy" ||
            method === "consume_hotp" ||
            method === "consume_custom_hotp",
        ),
      ).toBe(false);
      if (event === "not_paired")
        expect(client.getQueryData<Result<"status">>(statusKey)?.paired).toBe(false);
    },
  );

  it("allows locked index search but routes copy shortcuts to desktop unlock", async () => {
    client.setQueryData(statusKey, { version: 2, paired: true, unlocked: false });
    let result: ReturnType<typeof useItems>["data"];
    let actions: ReturnType<typeof useItemActions> | undefined;
    function Probe() {
      result = useItems("bank", false).data;
      actions = useItemActions("bank", false, vi.fn(), result);
      return null;
    }
    await render(createElement(Probe));
    expect(fake.call).toHaveBeenCalledWith("search", { query: "bank" });
    expect(result).toEqual({ unlocked: false, items: [login] });
    await act(async () => actions?.onCopy(login.id, "username"));
    expect(fake.call).toHaveBeenCalledWith("open_app");
    expect(fake.call.mock.calls.some(([method]) => method === "copy")).toBe(false);
  });
});

it.each([
  ["desktop_not_running", "Start rs-pass, then try again."],
  ["host_missing", "Settings → Browser extension"],
])("explains %s and connects after explicit retry", async (code, instruction) => {
  desktopPaired = false;
  fake.call.mockResolvedValueOnce({ ok: false, error: code });
  await render(createElement(PopupApp));
  expect(container.textContent).toContain(instruction);
  expect(container.textContent).not.toContain("Open rs-pass");
  const button = [...container.querySelectorAll("button")].find(
    (b) => b.textContent === "Try again",
  );
  expect(button).toBeDefined();
  await act(async () => button?.click());
  await settle();
  expect(container.textContent).toContain("Connect this browser");
  expect(fake.call.mock.calls.filter(([method]) => method === "status")).toHaveLength(2);
});

it.each([
  [1, 0],
  [2, 0],
  [0, 1],
  [0, 0],
])(
  "reports %i failed methods and %i device errors without losing counts",
  async (transport_errors, device_errors) => {
    desktopUnlocked = true;
    await render(createElement(PopupApp));
    const result = {
      attached: 1,
      pulled: 7,
      pushed: 3,
      conflicts: 0,
      failed: 0,
      transport_errors,
      device_errors,
    };
    fake.call.mockResolvedValueOnce({ ok: true, result });
    const button = [...container.querySelectorAll("button")].find(
      (b) => b.textContent === "Sync now",
    );
    expect(button).toBeDefined();
    await act(async () => button?.click());
    await settle();
    expect(container.textContent).toContain("Received 7, sent 3.");
    expect(container.textContent?.includes("Synced.")).toBe(!(transport_errors || device_errors));
    expect(container.textContent?.includes("Details in rs-pass.")).toBe(
      !!(transport_errors || device_errors),
    );
  },
);

it("confirms the exact embedded address from the popup and explains an unsuitable URL rule", async () => {
  desktopUnlocked = true;
  const row = { ...login, match: null, page: "7.doc", vault: "v", revision: "r" };
  const original = fake.call.getMockImplementation();
  const choices = ["one", "two"].map((ticket) => ({
    ticket,
    site: `https://${ticket}.test/signin`,
    top: "https://shop.test",
  }));
  fake.call.mockImplementation(async (method: string, params?: { ticket?: string }) => {
    if (method === "suggest") return { ok: true, result: { unlocked: true, items: [row] } };
    if (method === "fill")
      return params?.ticket
        ? { ok: false, error: "url_mismatch" }
        : { ok: true, result: { filled: false, choices } };
    return original?.(method, params);
  });
  await render(createElement(PopupApp));
  const click = async (text: string) => {
    const button = [...container.querySelectorAll("button")].find((b) => b.textContent === text);
    expect(button).toBeDefined();
    await act(async () => button?.click());
    await settle();
  };
  await click("Fill and add site");
  expect(container.textContent).toContain("https://shop.test");
  expect(fake.call.mock.calls.filter(([m]) => m === "fill")).toHaveLength(1);
  await click("Add and fill https://two.test/signin");
  expect(fake.call).toHaveBeenLastCalledWith("fill", {
    id: row.id,
    vault: "v",
    revision: "r",
    page: "7.doc",
    ticket: "two",
    add_site: true,
  });
  expect(container.textContent).toContain("Set the URL and matching rule in rs-pass.");
});
