import { describe, expect, it, vi } from "vitest";
import {
  estimateStrength,
  generatePassphrase,
  generatePassword,
  generatorHistoryCommands,
} from "./generator";
import { createState } from "./state";

describe("mock generator", () => {
  it("uses opaque ids for equal-time rows and expires them on clear", async () => {
    const copy = vi.fn(async (_value: string) => null);
    const history = generatorHistoryCommands({ ...createState(), unlocked: true }, copy);
    const time = vi.spyOn(Date, "now").mockReturnValue(42);
    try {
      await history.generatorHistoryAdd("first");
      await history.generatorHistoryAdd("other");
    } finally {
      time.mockRestore();
    }
    const rows = await history.generatorHistory();
    const [one, two] = rows;
    if (!one || !two) throw new Error("expected two rows");
    const selected = two.id;
    expect(one.id).not.toBe(selected);
    expect(one.at).toEqual(two.at);
    expect(JSON.stringify(rows)).not.toMatch(/first|other/);
    await history.generatorHistoryAdd("newer");
    expect(await history.generatorHistoryReveal(selected)).toBe("first");
    await history.generatorHistoryCopy(selected);
    expect(copy).toHaveBeenCalledWith("first");
    await history.generatorHistoryClear();
    await history.generatorHistoryAdd("first");
    await expect(history.generatorHistoryReveal(selected)).rejects.toMatchObject({
      code: "not_found",
    });
    await expect(history.generatorHistoryCopy(selected)).rejects.toMatchObject({
      code: "not_found",
    });
    expect(copy).toHaveBeenCalledTimes(1);
  });

  it("honours length and includes every enabled set", () => {
    const { value } = generatePassword({
      length: 16,
      lowercase: true,
      uppercase: true,
      digits: true,
      symbols: false,
      avoid_ambiguous: true,
    });
    expect(value).toHaveLength(16);
    expect(value).toMatch(/[a-z]/);
    expect(value).toMatch(/[A-Z]/);
    expect(value).toMatch(/\d/);
    expect(value).not.toMatch(/[^a-zA-Z\d]|[Il1O0o]/);
  });

  it("builds passphrases from words and separator", () => {
    const { value } = generatePassphrase({
      words: 4,
      separator: ".",
      capitalize: true,
    });
    expect(value.split(".")).toHaveLength(4);
    expect(value).toMatch(/^([A-Z][a-z]+\.){3}[A-Z][a-z]+$/);
  });

  it("scores longer mixed passwords higher", () => {
    expect(estimateStrength("abc").score).toBe(0);
    expect(estimateStrength("Tr0ub4dor&3-horse-Staple!").score).toBe(4);
  });

  it("caps estimates like zxcvbn and reports generator entropy past the cap", () => {
    expect(estimateStrength("x".repeat(128))).toMatchObject({ entropy_bits: 64, capped: true });
    const options = { lowercase: true, uppercase: true, digits: true, symbols: true };
    const generated = generatePassword({ ...options, length: 128, avoid_ambiguous: false });
    expect(generated.entropy_bits).toBeGreaterThan(800);
  });
});
