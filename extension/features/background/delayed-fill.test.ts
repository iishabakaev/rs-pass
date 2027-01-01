import { afterEach, expect, it, vi } from "vitest";
import { fillFromBackground, prepareFill, probeFill } from "@/features/autofill/background-fill";
import { runFill } from "@/features/commands/fill-command";
import type { Credentials } from "@/lib/bridge/protocol";
import { memoryArea, RecentItems } from "@/lib/bridge/recent-items";
import { handleInternal, type RouterDeps } from "./router";

const start = location.href;
afterEach(() => {
  history.replaceState({}, "", start);
  document.body.replaceChildren();
});

for (const source of ["popup", "command", "inline"] as const) {
  it.each(["route", "fields", "tab", "unchanged"] as const)(
    `delayed ${source} reply after %s`,
    async (change) => {
      history.pushState({}, "", "/login");
      document.body.innerHTML =
        '<form><input autocomplete="username"><input type="password"></form>';
      const user = document.querySelector("input") as HTMLInputElement;
      user.focus();
      let tab = { id: 3, url: location.href, frameId: 0 };
      const sender = { id: "ext", url: "chrome-extension://ext/popup.html" };
      const row = {
        id: "login",
        title: "Login",
        kind: "login",
        match: "host",
        has_password: true,
        has_totp: true,
      };
      const gate = Promise.withResolvers<Credentials>();
      const started = Promise.withResolvers<void>();
      const request = vi.fn(async (method: string) => {
        if (method === "fill") {
          started.resolve();
          return gate.promise;
        }
        if (method === "suggest") return { unlocked: true, items: [row] };
        return null;
      });
      const recent = new RecentItems(memoryArea());
      const remember = vi.spyOn(recent, "remember");
      const delivered = vi.fn();
      const deps: RouterDeps = {
        extensionId: "ext",
        origin: "chrome-extension://ext/",
        client: { request } as never,
        recent,
        activeTab: async () => tab,
        locate: async () => [tab],
        setPaired: async () => {},
        copyTotpEnabled: async () => true,
        probe: async (_target, msg) => probeFill(document, msg),
        deliverFill: async (target, credentials, role) => {
          const msg = {
            type: "fill",
            role,
            credentials,
            id: target.item,
            ticket: target.ticket,
            url: target.url,
          } as const;
          delivered();
          const reply = fillFromBackground(document, msg);
          expect(fillFromBackground(document, msg).filled).toBe(false);
          return reply;
        },
      };
      const listed = await handleInternal({ type: "bridge", method: "suggest" }, sender, deps);
      const page = (listed as { result: { items: { page: string }[] } }).result.items[0]?.page;
      const ticket =
        source === "inline"
          ? prepareFill(document, { type: "fill-prepare", url: location.href, id: row.id })
          : undefined;
      const action =
        source === "command"
          ? runFill({ ...deps, sendToTab: async () => undefined }, tab)
          : handleInternal(
              { type: "bridge", method: "fill", params: { id: row.id, page, ticket } },
              source === "inline" ? { id: "ext", url: tab.url, tab, frameId: 0 } : sender,
              deps,
            );
      await started.promise;
      if (change === "tab") tab = { ...tab, id: 4 };
      if (change === "route") history.pushState({}, "", "/other");
      if (change === "fields") {
        const old = document.querySelector('input[type="password"]') as HTMLInputElement;
        old.replaceWith(old.cloneNode());
        expect(document.activeElement).toBe(user);
      }
      gate.resolve({ username: "ann", password: "fixture", totp: "123456" });
      await action;
      const count = change === "unchanged" ? 1 : 0;
      expect(delivered).toHaveBeenCalledTimes(count);
      expect(remember).toHaveBeenCalledTimes(count);
      expect(request.mock.calls.filter(([op]) => op === "copy")).toHaveLength(count);
      expect(user.value).toBe(count ? "ann" : "");
      expect(document.querySelector<HTMLInputElement>('input[type="password"]')?.value).toBe(
        count ? "fixture" : "",
      );
    },
  );
}
