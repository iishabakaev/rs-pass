import { Trans } from "@lingui/react/macro";
import type { BiometricStatus } from "@/lib/backend";
import { MethodName } from "./MethodName";

/** "Turn on Face ID"; without a product name the feature, not the sensor. */
export function TurnOnLabel({ method }: { method: BiometricStatus["method"] }) {
  if (method === "biometrics" || method === null) return <Trans>Turn on biometric unlock</Trans>;
  return (
    <Trans>
      Turn on <MethodName method={method} />
    </Trans>
  );
}
