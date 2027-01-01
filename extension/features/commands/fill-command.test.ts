import { describe, expect, it, vi } from "vitest";
import type { Suggestion } from "@/lib/bridge/protocol";
import { memoryArea, RecentItems } from "@/lib/bridge/recent-items";
import { type CommandDeps, runFill } from "./fill-command";

const TAB = { id: 4, url: "https://shop.test/login", frameId: 0 };
const item = (id: string, over: Partial<Suggestion> = {}): Suggestion => ({
  id,
  title: id,
  username: null,
  kind: "login",
  has_password: true,
  has_totp: false,
  match: "domain",
  ...over,
});

function deps(items: Suggestion[], opened = false, unlocked = true) {
  const request = vi.fn(async (method: string, _p?: unknown) => {
    if (method === "suggest") return { unlocked, items };
    if (method === "fill") return { username: "u", password: "p", totp: null };
    return null;
  });
  const sendToTab = vi.fn(async (_tab: number, msg: unknown) =>
    (msg as { type: string }).type === "open-menu" ? { opened } : { filled: true },
  );
  const deliverFill = vi.fn(async () => ({ filled: true, totpWanted: false }));
  const d: CommandDeps = {
    client: { request } as unknown as CommandDeps["client"],
    deliverFill,
    activeTab: async () => TAB,
    probe: async () => "test",
    locate: async () => [TAB],
    sendToTab,
    setPaired: async () => {},
    recent: new RecentItems(memoryArea()),
  };
  return { d, request, sendToTab, deliverFill };
}

describe("runFill (shortcut, context menu)", () => {
  it("fills the only match at once, through the desktop URL check", async () => {
    const { d, request, sendToTab } = deps([item("a"), item("x", { match: null })]);
    await runFill(d, TAB);
    expect(request).toHaveBeenCalledWith("fill", { id: "a", url: TAB.url });
    expect(sendToTab).not.toHaveBeenCalled();
  });

  it("opens the inline menu to choose among several, else fills the first", async () => {
    const chooser = deps([item("a"), item("b")], true);
    await runFill(chooser.d, TAB, "password");
    expect(chooser.sendToTab).toHaveBeenCalledWith(4, {
      type: "open-menu",
      role: "password",
      ticket: "test",
      url: TAB.url,
    });
    expect(chooser.request).not.toHaveBeenCalledWith("fill", expect.anything());
    const noField = deps([item("a"), item("b")]);
    await runFill(noField.d, TAB);
    expect(noField.request).toHaveBeenCalledWith("fill", { id: "a", url: TAB.url });
  });

  it("prefers the item filled last in the tab", async () => {
    const { d, request } = deps([item("a"), item("b")]);
    await d.recent?.remember(TAB.id, "b");
    await runFill(d, TAB);
    expect(request).toHaveBeenCalledWith("fill", { id: "b", url: TAB.url });
  });

  it("only offers items that have the requested field", async () => {
    const { d, deliverFill } = deps([
      item("a", { has_totp: false }),
      item("b", { has_totp: true }),
    ]);
    await runFill(d, TAB, "totp");
    expect(deliverFill).toHaveBeenCalledWith(
      expect.objectContaining(TAB),
      { username: null, password: null, totp: null },
      "totp",
    );
  });

  it("asks to unlock in the app when locked and no menu could open", async () => {
    const { d, request } = deps([], false, false);
    await runFill(d, TAB);
    expect(request).toHaveBeenCalledWith("open_app", {});
  });

  it.each([undefined, "username", "password", "totp"] as const)(
    "never fills locked metadata for %s, even when it was the recent login",
    async (role) => {
      const { d, request, deliverFill } = deps(
        [item("a", { username: "alice", has_password: false, has_totp: false })],
        false,
        false,
      );
      await d.recent?.remember(TAB.id, "a");
      await runFill(d, TAB, role);
      expect(request).toHaveBeenCalledWith("open_app", {});
      expect(request).not.toHaveBeenCalledWith("fill", expect.anything());
      expect(deliverFill).not.toHaveBeenCalled();
    },
  );
});
