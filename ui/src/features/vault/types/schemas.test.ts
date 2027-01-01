import { describe, expect, it } from "vitest";
import { createVaultSchema, unlockSchema } from "./schemas";

describe("vault schemas", () => {
  it("requires a long, confirmed master password", () => {
    expect(createVaultSchema.safeParse({ password: "short", confirm: "short" }).success).toBe(
      false,
    );
    const mismatch = createVaultSchema.safeParse({ password: "long enough pw", confirm: "other" });
    expect(mismatch.error?.issues[0]?.path).toEqual(["confirm"]);
    expect(
      createVaultSchema.safeParse({ password: "long enough pw", confirm: "long enough pw" })
        .success,
    ).toBe(true);
  });

  it("normalises an optional Secret Key", () => {
    expect(unlockSchema.parse({ password: "x", secretKey: "" }).secretKey).toBe("");
    expect(
      unlockSchema.parse({ password: "x", secretKey: " rp1-aaaaa-bbbbb-ccccc-ddddd-eeeeee " })
        .secretKey,
    ).toBe("RP1-AAAAA-BBBBB-CCCCC-DDDDD-EEEEEE");
    expect(unlockSchema.safeParse({ password: "x", secretKey: "nope" }).success).toBe(false);
  });
});
