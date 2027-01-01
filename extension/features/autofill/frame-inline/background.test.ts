import { expect, it, vi } from "vitest";
import { handleFrameInline } from "./background";

it("fetches a matched frame login only after top-level approval and a live document check", async () => {
  const sender = {
    id: "ext",
    frameId: 4,
    url: "https://login.test/form",
    origin: "https://login.test",
    tab: { id: 8, url: "https://shop.test/buy" },
  };
  const row = { id: "key", kind: "login", title: "Order", match: "host", has_password: true };
  const credentials = { username: "u", password: "fixture", totp: null };
  const request = vi.fn(async (op: string) =>
    op === "fill" ? credentials : { unlocked: true, items: [row] },
  );
  const send = vi.fn();
  const deps = {
    extensionId: "ext",
    client: { request } as never,
    send,
    currentPage: async () => "top",
  };
  const choice = {
    type: "frame-inline-choose",
    ticket: "a".repeat(32),
    id: "key",
    role: "password",
    url: "https://other.test",
  };

  expect(await handleFrameInline(choice, { ...sender, origin: "null" }, deps)).toBeNull();
  expect(request).not.toHaveBeenCalled();
  expect(await handleFrameInline({ ...choice, id: "other" }, sender, deps)).toBeNull();
  expect(send).not.toHaveBeenCalled();
  send.mockResolvedValueOnce(false).mockResolvedValueOnce(true).mockResolvedValueOnce(false);
  expect(await handleFrameInline(choice, sender, deps)).toBeNull();
  expect(await handleFrameInline(choice, sender, deps)).toBeNull();
  expect(request.mock.calls.some(([op]) => op === "fill")).toBe(false);
  expect(send).toHaveBeenCalledWith(8, 0, {
    type: "frame-inline-confirm",
    title: row.title,
    origin: sender.origin,
    topOrigin: "https://shop.test",
    unlock: false,
  });
  expect(send).toHaveBeenCalledWith(8, 4, {
    type: "frame-inline-ready",
    ticket: choice.ticket,
    url: sender.url,
  });
  send.mockResolvedValue(true);
  expect(await handleFrameInline(choice, sender, deps)).toEqual({ credentials });
  expect(request).toHaveBeenLastCalledWith("fill", { id: "key", url: sender.url });
});

it("discards approved frame credentials after a change of active document", async () => {
  const sender = {
    id: "ext",
    frameId: 3,
    url: "https://form.test/",
    tab: { id: 8, url: "https://shop.test/" },
  };
  const item = { id: "key", kind: "login", title: "Order", match: "host", has_password: true };
  let page = "first";
  const request = vi.fn(async (op: string) => {
    if (op === "suggest") return { unlocked: true, items: [item] };
    page = "second";
    return { username: "ann", password: "fixture", totp: null };
  });
  const deps = {
    extensionId: "ext",
    client: { request } as never,
    send: async () => true,
    currentPage: async () => page,
  };
  const result = await handleFrameInline(
    { type: "frame-inline-choose", id: item.id, ticket: "a".repeat(32), role: "password" },
    sender,
    deps,
  );
  expect(request.mock.calls.some(([op]) => op === "fill")).toBe(true);
  expect(result).toBeNull();
});
