import { Trans } from "@lingui/react/macro";
import { FingerprintPatternIcon } from "lucide-react";
import { BrandMark } from "@/components/BrandMark";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { BackendError, type BiometricStatus } from "@/lib/backend";
import { useBiometricPrompt, usePromptOnce } from "../hooks/useBiometricPrompt";
import { MethodName } from "./MethodName";

interface BiometricUnlockScreenProps {
  method: BiometricStatus["method"];
  onUnlocked: () => void;
  onUsePassword: () => void;
}

/** Unlock screen while biometric unlock is allowed: asks at once, the password is one tap away. */
export function BiometricUnlockScreen({
  method,
  onUnlocked,
  onUsePassword,
}: BiometricUnlockScreenProps) {
  const unlock = useBiometricPrompt(onUnlocked);
  usePromptOnce(() => void unlock.prompt());
  const cancelled =
    unlock.error instanceof BackendError && unlock.error.code === "biometric_cancelled";

  return (
    <Card className="w-full max-w-sm">
      <CardHeader>
        <BrandMark className="mb-2 size-10" />
        <CardTitle level={1}>
          <Trans>Unlock vault</Trans>
        </CardTitle>
        <CardDescription>
          <Trans>
            Confirm with <MethodName method={method} />.
          </Trans>
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {cancelled ? (
          <p role="status" className="text-sm text-muted-foreground">
            <Trans>Cancelled. Try again or use your master password.</Trans>
          </p>
        ) : (
          <ErrorText error={unlock.error} />
        )}
        <Button disabled={unlock.pending} onClick={() => void unlock.prompt()}>
          <FingerprintPatternIcon />
          <Trans>
            Unlock with <MethodName method={method} />
          </Trans>
        </Button>
        <Button variant="link" onClick={onUsePassword}>
          <Trans>Use master password</Trans>
        </Button>
      </CardContent>
    </Card>
  );
}
