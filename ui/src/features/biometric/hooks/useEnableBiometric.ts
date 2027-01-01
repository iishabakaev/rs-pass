import { type FormEvent, useState } from "react";
import { type BiometricStatus, backend } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";

export function useEnableBiometric(
  onClose: () => void,
  onEnabled: (status: BiometricStatus) => void,
) {
  const [password, setPassword] = useState("");
  const enable = useSecretAction((pw: string) => backend.biometricEnable(pw));
  const dismiss = () => {
    setPassword("");
    enable.clearError();
    onClose();
  };
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const result = await enable.run(password);
    setPassword("");
    if (result.ok) {
      onEnabled(result.value);
      dismiss();
    }
  };
  return { password, setPassword, enable, dismiss, submit };
}
