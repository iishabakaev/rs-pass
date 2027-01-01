import { afterEach, describe, expect, it, vi } from "vitest";
import type { ItemInput } from "../backend";
import { createMockBackend } from "./backend";

const URI = "otpauth://hotp/Example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0";

const input = (kind: "login" | "totp"): ItemInput => ({
  kind,
  title: "Counter code",
  tags: [],
  favorite: false,
  notes: "",
  fields: {},
  secrets: { [kind === "login" ? "totp" : "uri"]: URI },
  custom: [],
});

afterEach(() => vi.unstubAllGlobals());

async function setup(kind: "login" | "totp") {
  const backend = createMockBackend();
  await backend.vaultCreate("password");
  await backend.settingsSet({ ...(await backend.settingsGet()), clipboard_clear_seconds: 0 });
  const id = await backend.itemCreate(input(kind), null);
  return { backend, id, field: kind === "login" ? "totp" : "uri" };
}

describe("HOTP browser preview", () => {
  it("copies only the selected custom field, retains failures and refuses ambiguous labels", async () => {
    const { backend, id } = await setup("login");
    const custom = { label: "Exact", kind: "totp" as const, section: null, value: URI };
    await backend.itemUpdate(
      id,
      { ...input("login"), custom: [custom] },
      (await backend.itemGet(id)).revision,
    );
    const detail = await backend.itemGet(id);
    expect(detail.custom[0]).toMatchObject({ value: null, hotp: { label: "Exact" } });
    const writeText = vi.fn(async () => {
      expect(await backend.itemReveal(id, "custom:0")).toContain("counter=1");
      throw new Error("clipboard unavailable");
    });
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    await expect(backend.totpConsumeCustomHotp(id, { label: "Exact" })).rejects.toThrow(
      "clipboard unavailable",
    );
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(await backend.itemReveal(id, "totp")).toBe(URI);
    expect(await backend.itemReveal(id, "custom:0")).toContain("counter=1");
    await backend.itemUpdate(
      id,
      {
        ...input("login"),
        custom: [custom, { ...custom, kind: "hidden" }],
      },
      (await backend.itemGet(id)).revision,
    );
    expect((await backend.itemGet(id)).custom.every((field) => !field.hotp)).toBe(true);
    for (const source of [{ label: "Exact" }, { label: "exact" }, { id: "0" }]) {
      await expect(backend.totpConsumeCustomHotp(id, source)).rejects.toMatchObject({
        code: "not_found",
      });
    }
    expect(writeText).toHaveBeenCalledTimes(1);
  });

  it.each(["login", "totp"] as const)(
    "consumes %s only through the explicit action",
    async (kind) => {
      const { backend, id, field } = await setup(kind);
      const writeText = vi.fn(async () => {});
      vi.stubGlobal("navigator", { clipboard: { writeText } });
      expect((await backend.itemGet(id)).hotp).toBe(true);
      await expect(backend.totpCode(id)).rejects.toMatchObject({ code: "invalid_input" });
      await expect(backend.itemCopy(id, "totp_code")).rejects.toMatchObject({
        code: "invalid_input",
      });
      expect(await backend.itemReveal(id, field)).toBe(URI);
      expect(await backend.itemHistory(id)).toEqual([]);
      await Promise.all([backend.totpConsumeHotp(id), backend.totpConsumeHotp(id)]);
      expect(writeText.mock.calls).toEqual([["755224"], ["287082"]]);
      expect(await backend.itemReveal(id, field)).toContain("counter=2");
      expect(await backend.itemHistory(id)).toHaveLength(2);
    },
  );

  it("keeps the committed counter after clipboard failure and never retries", async () => {
    const { backend, id, field } = await setup("login");
    const writeText = vi.fn(async () => {
      expect(await backend.itemReveal(id, field)).toContain("counter=1");
      throw new Error("clipboard unavailable");
    });
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    await expect(backend.totpConsumeHotp(id)).rejects.toThrow("clipboard unavailable");
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(await backend.itemReveal(id, field)).toContain("counter=1");
    await backend.itemTrash(id);
    await expect(backend.totpConsumeHotp(id)).rejects.toMatchObject({ code: "not_found" });
    expect(await backend.itemReveal(id, field)).toContain("counter=1");
    await backend.vaultLock();
    await expect(backend.totpConsumeHotp(id)).rejects.toMatchObject({ code: "locked" });
    expect(writeText).toHaveBeenCalledTimes(1);
  });
});
