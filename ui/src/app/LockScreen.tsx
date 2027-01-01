import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useBiometricStatus } from "@/features/biometric/api/biometric";
import { BiometricUnlockButton } from "@/features/biometric/components/BiometricUnlockButton";
import { BiometricUnlockScreen } from "@/features/biometric/components/BiometricUnlockScreen";
import { useHardwareKeyStatus } from "@/features/hardware-key/api/hardware-key";
import { refreshLockScreen } from "@/features/vault/api/status";
import { UnlockForm } from "@/features/vault/components/UnlockForm";
import { usePlatform } from "@/lib/platform";

/** Biometric prompt first when allowed; the master password form otherwise or on request. */
export function LockScreen() {
  const client = useQueryClient();
  const { data: biometric, isPending } = useBiometricStatus();
  const platform = usePlatform();
  const { data: hardwareKey } = useHardwareKeyStatus(platform === "desktop");
  const [password, setPassword] = useState(false);
  const unlocked = () => refreshLockScreen(client);
  useEffect(() => {
    const refresh = () => refreshLockScreen(client);
    window.addEventListener("focus", refresh);
    return () => window.removeEventListener("focus", refresh);
  }, [client]);
  if (isPending) return null;
  if (biometric?.allowed_now && !password) {
    return (
      <BiometricUnlockScreen
        method={biometric.method}
        onUnlocked={unlocked}
        onUsePassword={() => setPassword(true)}
      />
    );
  }
  return (
    <UnlockForm
      biometric={<BiometricUnlockButton onUnlocked={unlocked} />}
      yubikey={hardwareKey?.slot != null}
    />
  );
}
