import { Trans } from "@lingui/react/macro";
import { FingerprintPatternIcon } from "lucide-react";
import { useEffect } from "react";
import { BrandMark } from "@/components/BrandMark";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useBiometricStatus, useEnableBiometricNewVault } from "../api/biometric";
import { MethodName } from "./MethodName";
import { TurnOnLabel } from "./TurnOnLabel";

/** First-run step after the Emergency Kit; skips itself where biometrics are not set up. */
export function BiometricOffer({ onDone }: { onDone: () => void }) {
  const { data: status, isError } = useBiometricStatus();
  const enable = useEnableBiometricNewVault();
  const offered = status?.availability === "available" && !status.enabled;
  const skip = isError || (status !== undefined && !offered);
  useEffect(() => {
    if (skip) onDone();
  }, [skip, onDone]);
  if (!offered) return null;

  return (
    <Card className="w-full max-w-md">
      <CardHeader>
        <BrandMark className="mb-2 size-10" />
        <CardTitle level={1}>
          <Trans>
            Unlock with <MethodName method={status.method} />?
          </Trans>
        </CardTitle>
        <CardDescription>
          <Trans>
            Open rs-pass without typing the master password. You still need it if you do not unlock
            for 14 days and after 5 failed attempts. You can change this in Settings → Security.
          </Trans>
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <ErrorText error={enable.error} />
        <Button
          disabled={enable.isPending}
          onClick={() => enable.mutate(undefined, { onSuccess: onDone })}
        >
          <FingerprintPatternIcon />
          <TurnOnLabel method={status.method} />
        </Button>
        <Button variant="ghost" onClick={onDone}>
          <Trans>Not now</Trans>
        </Button>
      </CardContent>
    </Card>
  );
}
