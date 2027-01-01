import { describe, expect, it } from "vitest";
import { normalizeSecretKey } from "./secret-key";

const KEY = "RP1-3A3QH-YBBQ3-GWDZV-LGWAA-3UEWTT";

describe("normalizeSecretKey", () => {
  it("rebuilds the kit form from lowercase, spaces and other separators", () => {
    expect(normalizeSecretKey(KEY)).toBe(KEY);
    expect(normalizeSecretKey("rp1 3a3qh ybbq3 gwdzv lgwaa 3uewtt")).toBe(KEY);
    expect(normalizeSecretKey(" RP1-3A3QH YBBQ3_GWDZV.LGWAA-3UEWTT\n")).toBe(KEY);
    expect(normalizeSecretKey("3A3QHYBBQ3GWDZVLGWAA3UEWTT")).toBe(KEY);
  });

  it("leaves a wrong length or alphabet for the format check", () => {
    expect(normalizeSecretKey(" RP1-3A3QH ")).toBe("RP1-3A3QH");
    expect(normalizeSecretKey("RP1-3A3QH-YBBQ3-GWDZV-LGWAA-3UEWT1")).toBe(
      "RP1-3A3QH-YBBQ3-GWDZV-LGWAA-3UEWT1",
    );
    expect(normalizeSecretKey("")).toBe("");
  });
});
