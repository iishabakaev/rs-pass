import { Trans } from "@lingui/react/macro";
import { useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Switch } from "@/components/ui/switch";
import type { BiometricStatus } from "@/lib/backend";
import { isMobilePlatform, usePlatform } from "@/lib/platform";
import { useBiometricStatus, useDisableBiometric, useSetBiometricStatus } from "../api/biometric";
import { EnableBiometricDialog } from "./EnableBiometricDialog";
import { MethodName } from "./MethodName";
import { PasswordReminder } from "./PasswordReminder";

function Unavailable({ availability }: { availability: BiometricStatus["availability"] }) {
  const mobile = isMobilePlatform(usePlatform());
  switch (availability) {
    case "not_set_up":
      return mobile ? (
        <Trans>Set up a screen lock and biometrics in system settings first.</Trans>
      ) : (
        <Trans>Set up Touch ID or Windows Hello in system settings first.</Trans>
      );
    case "needs_signed_app":
      return (
        <Trans>Needs the signed app from the official download; this build cannot use it.</Trans>
      );
    case "unsupported":
      return <Trans>Not available on this system.</Trans>;
    default:
      return <Trans>Unlock without typing the master password on this device.</Trans>;
  }
}

/** Settings → Security row: biometric unlock on/off for this vault on this device. */
export function BiometricSetting() {
  const { data: status, error } = useBiometricStatus();
  const disable = useDisableBiometric();
  const setStatus = useSetBiometricStatus();
  const [enabling, setEnabling] = useState(false);
  const available = status?.availability === "available";

  return (
    <div className="flex flex-col gap-1 px-4 py-3">
      <div className="flex items-center justify-between gap-6">
        <div className="min-w-0">
          <p id="biometric-unlock" className="text-sm font-medium">
            <Trans>
              Unlock with <MethodName method={status?.method ?? null} />
            </Trans>
          </p>
          <p className="text-xs text-muted-foreground">
            {status && <Unavailable availability={status.availability} />}
          </p>
        </div>
        <Switch
          aria-labelledby="biometric-unlock"
          checked={Boolean(status?.enabled)}
          disabled={!status || (!available && !status.enabled) || disable.isPending}
          onCheckedChange={(on) => (on ? setEnabling(true) : disable.mutate())}
        />
      </div>
      <ErrorText error={error ?? disable.error} />
      {status?.enabled && <PasswordReminder days={status.password_reminder_days} />}
      <EnableBiometricDialog
        open={enabling}
        method={status?.method ?? null}
        onClose={() => setEnabling(false)}
        onEnabled={setStatus}
      />
    </div>
  );
}
