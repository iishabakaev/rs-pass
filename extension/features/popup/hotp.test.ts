import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { onlineManager, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CustomHotpSource, Result, Suggestion } from "@/lib/bridge/protocol";
import { itemsKey, statusKey } from "./api/bridge-queries";
import { ResultList } from "./components/ResultList";
import { useItemActions } from "./hooks/useItemActions";
import { useResultNavigation } from "./hooks/useResultNavigation";

const fake = vi.hoisted(() => ({ call: vi.fn() }));
vi.mock("@/lib/bridge/call", () => ({ callBridge: fake.call }));

const login: Suggestion = {
  id: "bank",
  title: "Bank",
  username: null,
  kind: "login",
  has_password: false,
  has_totp: false,
  has_hotp: true,
  match: "host",
};
const standalone: Suggestion = { ...login, kind: "totp", match: null };
const customNote: Suggestion = {
  ...standalone,
  kind: "note",
  match: "host",
  has_hotp: undefined,
  custom_hotps: [{ label: "Custom OTP", source: { label: "Custom OTP" } }],
};
const kinds = [
  ["login", login],
  ["standalone", standalone],
] as const;

let root: Root;
let client: QueryClient;
let container: HTMLDivElement;
let actions: ReturnType<typeof useItemActions>;
let notice: string | null;
let snapshot: Result<"suggest">;

beforeEach(() => {
  notice = null;
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
  vi.useFakeTimers();
  client = new QueryClient({
    defaultOptions: { queries: { gcTime: Infinity }, mutations: { retry: 3 } },
  });
  snapshot = { unlocked: true, items: [login] };
  client.setQueryData(statusKey, { version: 2, paired: true, unlocked: true });
  client.setQueryData([...itemsKey, true, ""], snapshot);
  snapshot = client.getQueryData([...itemsKey, true, ""]) as Result<"suggest">;
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  fake.call.mockReset();
  fake.call.mockResolvedValue({ ok: true, result: null });
});

afterEach(async () => {
  await act(async () => root.unmount());
  client.clear();
  container.remove();
  onlineManager.setOnline(true);
  vi.useRealTimers();
});

function Probe({ item = login, unlocked = true }: { item?: Suggestion; unlocked?: boolean }) {
  actions = useItemActions(
    "",
    unlocked,
    (text) => {
      notice = text;
    },
    snapshot,
  );
  const navigation = useResultNavigation([item], actions.onFill, actions.onCopy, () => {});
  return createElement(
    "div",
    null,
    createElement("input", { "aria-label": "Search", onKeyDown: navigation.onKeyDown }),
    createElement(ResultList, {
      id: "results",
      items: [item],
      picked: item,
      onPick: () => {},
      onFill: actions.onFill,
      onCopy: actions.onCopy,
      onConsumeHotp: actions.onConsumeHotp,
      hotpPending: actions.hotpPending,
      unlocked,
    }),
  );
}

async function settle() {
  await act(async () => {
    await vi.runOnlyPendingTimersAsync();
  });
}

async function render(item = login, unlocked = true) {
  client.setQueryData([...itemsKey, true, ""], { unlocked, items: [item] });
  snapshot = client.getQueryData([...itemsKey, true, ""]) as Result<"suggest">;
  await act(async () => {
    root.render(
      createElement(
        I18nProvider,
        { i18n },
        createElement(QueryClientProvider, { client }, createElement(Probe, { item, unlocked })),
      ),
    );
  });
  await settle();
}

async function openMenu() {
  const trigger = container.querySelector<HTMLButtonElement>('[aria-label="Copy from Bank"]');
  await act(async () => trigger?.click());
  await settle();
  return [...document.querySelectorAll<HTMLElement>('[role="menuitem"]')];
}

describe("explicit HOTP popup copy", () => {
  it("never offers or triggers Fill for standalone HOTP, even with stale match metadata", async () => {
    await render({ ...standalone, match: "host" });
    expect(container.textContent).not.toContain("Fill");
    const option = container.querySelector<HTMLElement>('[role="option"]');
    const search = container.querySelector<HTMLInputElement>("input");
    await act(async () => {
      option?.click();
      search?.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    });
    await settle();
    expect(fake.call).not.toHaveBeenCalled();
    const menu = await openMenu();
    expect(menu.some((item) => item.textContent === "Generate and copy next code")).toBe(true);
  });

  it.each(kinds)(
    "%s offers an explicit action; ordinary code shortcut stays passive",
    async (_kind, item) => {
      await render(item);
      expect(fake.call).not.toHaveBeenCalled();
      const menu = await openMenu();
      const consume = menu.find((item) => item.textContent === "Generate and copy next code");
      expect(consume).toBeDefined();
      expect(document.body.textContent).toContain("Failed delivery may skip a code.");
      expect(menu.some((item) => item.textContent === "Copy code")).toBe(false);
      await act(async () => consume?.click());
      await settle();
      expect(fake.call).toHaveBeenCalledExactlyOnceWith("consume_hotp", { id: "bank" });
      expect(notice).toContain("Copied.");
      await act(async () => actions.onCopy("bank", "totp"));
      expect(fake.call).toHaveBeenLastCalledWith("copy", { id: "bank", field: "totp" });
      expect(fake.call.mock.calls.filter(([method]) => method === "consume_hotp")).toHaveLength(1);
    },
  );

  it.each([
    ["old desktop or viewer", { ...login, has_hotp: undefined }, true],
    ["locked", login, false],
    ["old desktop standalone", { ...standalone, has_hotp: undefined }, true],
    ["locked standalone", standalone, false],
    ["locked custom", customNote, false],
  ] as const)("hides HOTP for %s", async (_case, item, unlocked) => {
    await render(item, unlocked);
    expect(container.querySelector('[aria-label="Copy from Bank"]')).toBeNull();
    expect(fake.call).not.toHaveBeenCalled();
  });

  it.each(kinds)(
    "%s serializes clicks offline and refreshes after failed delivery",
    async (_kind, item) => {
      const pending = Promise.withResolvers<unknown>();
      fake.call.mockReturnValueOnce(pending.promise);
      onlineManager.setOnline(false);
      await render(item);
      const invalidate = vi.spyOn(client, "invalidateQueries");
      await act(async () => {
        void actions.onConsumeHotp("bank");
        void actions.onConsumeHotp("bank");
      });
      await settle();
      expect(fake.call).toHaveBeenCalledExactlyOnceWith("consume_hotp", { id: "bank" });
      expect(actions.hotpPending).toBe(true);
      const menu = await openMenu();
      expect(
        menu
          .find((item) => item.textContent === "Generate and copy next code")
          ?.getAttribute("aria-disabled"),
      ).toBe("true");
      await act(async () => pending.resolve({ ok: false, error: "timeout", code: "private-code" }));
      await settle();
      expect(notice).toContain("The counter may have advanced.");
      expect(notice).not.toContain("private-code");
      expect(actions.hotpPending).toBe(false);
      expect(invalidate).toHaveBeenCalledWith({ queryKey: itemsKey });
      expect(fake.call).toHaveBeenCalledTimes(1);
      expect(
        JSON.stringify(
          client
            .getMutationCache()
            .getAll()
            .map((mutation) => mutation.state),
        ),
      ).not.toContain("private-code");
      await act(async () => actions.onConsumeHotp("bank"));
      await settle();
      expect(fake.call).toHaveBeenCalledTimes(2);
    },
  );

  it.each([
    { id: "b78b2a1f-d040-4f5e-bf96-6ab2df294ac6" },
    { label: " Legacy OTP " },
  ] satisfies CustomHotpSource[])(
    "copies a selected custom HOTP on a note without passive consumption or Fill: %j",
    async (source) => {
      const item = {
        ...standalone,
        kind: "note",
        has_hotp: undefined,
        custom_hotps: [{ label: "Custom OTP", source }],
      };
      await render(item);
      expect(container.textContent).not.toContain("Fill");
      await act(async () => {
        container.querySelector<HTMLElement>('[role="option"]')?.click();
        container
          .querySelector<HTMLInputElement>("input")
          ?.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
      });
      await settle();
      expect(fake.call).not.toHaveBeenCalled();
      const menu = await openMenu();
      const consume = menu.find((item) => item.textContent?.includes("Custom OTP"));
      expect(consume?.textContent).toContain("Generate and copy next code");
      expect(menu.some((item) => item.textContent === "Copy code")).toBe(false);
      await act(async () => consume?.click());
      await settle();
      expect(fake.call).toHaveBeenCalledExactlyOnceWith("consume_custom_hotp", {
        id: "bank",
        source,
      });
      expect(notice).toContain("Copied.");
    },
  );

  it("serializes custom and built-in clicks, refreshes failed custom delivery, and retries only by click", async () => {
    const source = { label: " Legacy OTP " };
    const item = { ...login, custom_hotps: [{ label: "Custom OTP", source }] };
    const pending = Promise.withResolvers<unknown>();
    fake.call.mockReturnValueOnce(pending.promise);
    onlineManager.setOnline(false);
    await render(item);
    const invalidate = vi.spyOn(client, "invalidateQueries");
    await act(async () => {
      void actions.onConsumeHotp("bank", source);
      void actions.onConsumeHotp("bank");
      void actions.onConsumeHotp("bank", source);
    });
    await settle();
    expect(fake.call).toHaveBeenCalledExactlyOnceWith("consume_custom_hotp", {
      id: "bank",
      source,
    });
    const menu = await openMenu();
    const consumes = menu.filter((item) => item.textContent?.includes("Generate and copy"));
    expect(consumes).toHaveLength(2);
    expect(consumes.every((item) => item.getAttribute("aria-disabled") === "true")).toBe(true);
    expect(document.body.textContent?.match(/Failed delivery may skip a code/g)).toHaveLength(1);
    await act(async () => pending.resolve({ ok: false, error: "timeout", code: "private-code" }));
    await settle();
    expect(notice).toContain("The counter may have advanced.");
    expect(notice).not.toContain("private-code");
    expect(invalidate).toHaveBeenCalledWith({ queryKey: itemsKey });
    expect(actions.hotpPending).toBe(false);
    expect(fake.call).toHaveBeenCalledTimes(1);
    await act(async () => actions.onConsumeHotp("bank", source));
    await settle();
    expect(fake.call).toHaveBeenCalledTimes(2);
    expect(fake.call.mock.calls.every(([method]) => method === "consume_custom_hotp")).toBe(true);
  });

  it("refuses custom selectors absent from the current snapshot without a built-in fallback", async () => {
    const source = { label: " Legacy OTP " };
    await render({ ...login, custom_hotps: [{ label: "Custom OTP", source }] });
    for (const selection of [
      { id: "unknown" },
      { label: "Legacy OTP" },
      { label: " legacy otp " },
      { label: "" },
      { id: "unknown", label: source.label },
    ]) {
      await act(async () => actions.onConsumeHotp("bank", selection));
    }
    expect(fake.call).not.toHaveBeenCalled();
    await render(login);
    await act(async () => actions.onConsumeHotp("bank", source));
    expect(fake.call).not.toHaveBeenCalled();
  });
});
