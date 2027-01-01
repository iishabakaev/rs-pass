import { Trans } from "@lingui/react/macro";
import type { BiometricStatus } from "@/lib/backend";

export function MethodName({ method }: { method: BiometricStatus["method"] }) {
  if (method === "touch_id") return "Touch ID";
  if (method === "face_id") return "Face ID";
  if (method === "windows_hello") return "Windows Hello";
  return <Trans>biometrics</Trans>;
}
