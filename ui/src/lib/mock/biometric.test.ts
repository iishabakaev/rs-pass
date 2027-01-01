import { describe, expect, it } from "vitest";
import { createMockBackend } from "./backend";

describe("mock biometric unlock", () => {
  it("needs the master password to enable, then unlocks without it", async () => {
    const backend = createMockBackend();
    await backend.vaultCreate("correct horse battery");
    await expect(backend.biometricEnable("nope")).rejects.toMatchObject({
      code: "wrong_password",
    });
    expect((await backend.biometricEnable("correct horse battery")).allowed_now).toBe(true);

    await backend.vaultLock();
    await backend.biometricUnlock();
    expect(await backend.vaultStatus()).toBe("unlocked");

    await backend.biometricDisable();
    await backend.vaultLock();
    await expect(backend.biometricUnlock()).rejects.toMatchObject({
      code: "biometric_unavailable",
    });
  });

  it("turns on once right after creating the vault, without the password", async () => {
    const backend = createMockBackend();
    await backend.vaultCreate("correct horse battery");
    expect((await backend.biometricEnableNewVault()).enabled).toBe(true);
    await expect(backend.biometricEnableNewVault()).rejects.toMatchObject({
      code: "biometric_password_required",
    });
  });
});
