import { describe, expect, it } from "vitest";
import { computeTotp, parseTotp } from "./totp";

// RFC 6238 appendix B, seed "12345678901234567890".
const SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

describe("totp", () => {
  it("matches the RFC 6238 SHA1 vectors", async () => {
    const params = { secret: SEED, algorithm: "SHA1", digits: 8, period: 30 } as const;
    expect((await computeTotp(params, 59_000)).code).toBe("94287082");
    expect((await computeTotp(params, 1_111_111_109_000)).code).toBe("07081804");
  });

  it("reports seconds left in the period", async () => {
    const totp = await computeTotp(parseTotp(SEED), 65_000);
    expect(totp).toMatchObject({ remaining: 25, period: 30 });
    expect(totp.code).toHaveLength(6);
  });

  it("parses otpauth URIs", () => {
    expect(
      parseTotp(`otpauth://totp/x?secret=${SEED}&digits=8&period=60&algorithm=sha256`),
    ).toEqual({
      secret: SEED,
      algorithm: "SHA256",
      digits: 8,
      period: 60,
    });
  });
});
