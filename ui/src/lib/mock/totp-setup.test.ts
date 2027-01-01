import { afterEach, expect, it, vi } from "vitest";
import { type ItemInput, itemKey } from "../backend";
import { createMockBackend } from "./backend";

const link = (name: string) =>
  globalThis.rsPassMockOpenOtpauth?.(
    `otpauth://totp/Example:${name}?secret=JBSWY3DPEHPK3PXP&issuer=Example`,
  );
const login: ItemInput = {
  kind: "login",
  title: "Example",
  tags: [],
  favorite: false,
  notes: "",
  fields: {},
  secrets: {},
  custom: [],
};
afterEach(() => vi.useRealTimers());

it("binds Add, Replace, Save new and Cancel to a shown request and a live revision", async () => {
  const mock = createMockBackend();
  await mock.vaultCreate("password");
  const work = await mock.vaultAdd("Work");
  const id = await mock.itemCreate(login, work.id);
  const old = await mock.itemCreate({ ...login, secrets: { totp: "JBSWY3DPEHPK3PXP" } }, null);
  link("a");
  const a = await mock.totpSetupPending(null);
  if (!a) throw new Error("expected first request");
  expect(a.logins).toHaveLength(2);
  link("b");
  for (const { target, has_code } of a.logins) {
    await expect(mock.totpSetupApply(a.request_id, target, has_code)).rejects.toMatchObject({
      code: "not_found",
    });
  }
  await expect(mock.totpSetupApply(a.request_id, null, false)).rejects.toMatchObject({
    code: "not_found",
  });
  await expect(mock.totpSetupCancel(a.request_id)).rejects.toMatchObject({ code: "not_found" });
  expect(await mock.itemHistory(old)).toHaveLength(0);
  expect(await mock.itemList({})).toHaveLength(2);
  const shown = async () => {
    const b = await mock.totpSetupPending(null);
    const target = b?.logins.find((i) => i.target.id === id)?.target;
    if (!b || !target) throw new Error("expected Work login");
    expect(b.account).toBe("b");
    return { request: b.request_id, target };
  };
  const b = await shown();
  await expect(mock.totpSetupCancel(a.request_id)).rejects.toMatchObject({ code: "not_found" });
  await expect(mock.totpSetupApply(a.request_id, b.target, false)).rejects.toMatchObject({
    code: "not_found",
  });
  await mock.itemUpdate(id, { ...login, notes: "changed" }, b.target.revision);
  await expect(mock.totpSetupApply(b.request, b.target, false)).rejects.toMatchObject({
    code: "item_changed",
  });
  const active = await shown();
  await mock.itemTrash(id);
  await expect(mock.totpSetupApply(b.request, active.target, false)).rejects.toMatchObject({
    code: "not_found",
  });
  await mock.itemRestore(id);
  const fresh = await shown();
  expect(await mock.totpSetupApply(b.request, fresh.target, false)).toBe(itemKey(work.id, id));
  await expect(mock.totpSetupApply(b.request, fresh.target, false)).rejects.toMatchObject({
    code: "not_found",
  });
  expect(await mock.totpSetupPending(null)).toBeNull();
});

it("expires from receipt while locked and discards a shown setup on lock", async () => {
  vi.useFakeTimers();
  const mock = createMockBackend();
  await mock.vaultCreate("password");
  await mock.vaultLock();
  link("waiting");
  vi.advanceTimersByTime(540_000);
  await mock.vaultUnlock("password", null);
  const first = await mock.totpSetupPending(null);
  expect(first?.remaining_ms).toBe(60_000);
  vi.advanceTimersByTime(30_000);
  expect((await mock.totpSetupPending("other"))?.remaining_ms).toBe(30_000);
  vi.advanceTimersByTime(90_000);
  expect(await mock.totpSetupPending(null)).toBeNull();
  link("shown");
  const shown = await mock.totpSetupPending(null);
  await mock.vaultLock();
  await mock.vaultUnlock("password", null);
  await expect(mock.totpSetupApply(shown?.request_id ?? "", null, false)).rejects.toMatchObject({
    code: "not_found",
  });
});
