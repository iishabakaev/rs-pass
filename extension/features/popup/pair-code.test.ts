import { describe, expect, it } from "vitest";
import { randomPairCode } from "./pair-code";

describe("randomPairCode", () => {
  it("returns six digits", () => {
    for (let i = 0; i < 50; i++) expect(randomPairCode()).toMatch(/^\d{6}$/);
  });

  it("pads and rejects biased values", () => {
    const values = [0xffff_ffff, 42];
    const fake = (buf: Uint32Array) => {
      buf[0] = values.shift() ?? 0;
    };
    expect(randomPairCode(fake)).toBe("000042");
  });
});
