import { type Backend, BackendError, type BiometricStatus, type Platform } from "../backend";
import type { MockState } from "./state";

type BiometricCommands = Pick<
  Backend,
  | "biometricStatus"
  | "biometricEnable"
  | "biometricEnableNewVault"
  | "biometricSetPasswordReminder"
  | "biometricDisable"
  | "biometricUnlock"
>;

/** `localStorage` key: while set, the mock's biometric check reports "cancelled" (e2e). */
const MOCK_BIOMETRIC_CANCEL_KEY = "rs-pass:mock-biometric-cancel";

const cancelled = () => {
  try {
    return globalThis.localStorage?.getItem(MOCK_BIOMETRIC_CANCEL_KEY) !== null;
  } catch {
    return false;
  }
};

const METHODS = {
  desktop: "touch_id",
  android: "biometrics",
  ios: "face_id",
} as const satisfies Record<Platform, BiometricStatus["method"]>;

/** Browser stand-in: the check always succeeds; no 14 days, failure count or reminder due. */
export function biometricCommands(
  state: MockState,
  platform: Platform = "desktop",
): BiometricCommands {
  let enabled = false;
  let reminder = 0;
  const status = (): BiometricStatus => ({
    availability: "available",
    method: METHODS[platform],
    enabled,
    allowed_now: enabled,
    password_reminder_days: reminder,
  });
  return {
    biometricStatus: async () => status(),
    biometricEnable: async (password) => {
      if (!state.unlocked) throw new BackendError("locked");
      if (password !== state.password) throw new BackendError("wrong_password");
      enabled = true;
      return status();
    },
    biometricEnableNewVault: async () => {
      if (!state.unlocked) throw new BackendError("locked");
      if (!state.biometricOffer) throw new BackendError("biometric_password_required");
      state.biometricOffer = false;
      enabled = true;
      return status();
    },
    biometricSetPasswordReminder: async (days) => {
      if (![0, 7, 30, 90].includes(days)) throw new BackendError("invalid_input");
      reminder = days;
      return status();
    },
    biometricDisable: async () => {
      enabled = false;
      return status();
    },
    biometricUnlock: async () => {
      if (!enabled) throw new BackendError("biometric_unavailable");
      if (cancelled()) throw new BackendError("biometric_cancelled");
      state.unlocked = true;
      return null;
    },
  };
}
