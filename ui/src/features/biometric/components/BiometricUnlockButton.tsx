import { Trans } from "@lingui/react/macro";
import { FingerprintPatternIcon } from "lucide-react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { useBiometricStatus } from "../api/biometric";
import { useBiometricPrompt } from "../hooks/useBiometricPrompt";
import { MethodName } from "./MethodName";

/** Unlock-screen action; shown only while the policy allows biometric unlock. */
export function BiometricUnlockButton({ onUnlocked }: { onUnlocked: () => void }) {
  const { data: status } = useBiometricStatus();
  const unlock = useBiometricPrompt(onUnlocked);
  if (!status?.allowed_now && !unlock.error) return null;

  return (
    <div className="flex flex-col gap-2">
      {status?.allowed_now && (
        <Button variant="outline" disabled={unlock.pending} onClick={() => void unlock.prompt()}>
          <FingerprintPatternIcon />
          <Trans>
            Unlock with <MethodName method={status.method} />
          </Trans>
        </Button>
      )}
      <ErrorText error={unlock.error} />
    </div>
  );
}
