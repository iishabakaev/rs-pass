import { useLingui } from "@lingui/react/macro";
import { useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useId, useRef, useState } from "react";
import { useAppForm } from "@/components/form/app-form";
import { BackendError, backend } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";
import { refreshLockScreen } from "../api/status";
import { unlockSchema } from "../types/schemas";

/** Unlock form: master password, the Secret Key field once shown, and the error to show. */
export function useUnlock() {
  const { t } = useLingui();
  const client = useQueryClient();
  const [keyShown, setKeyShown] = useState(false);
  const [yubikey, setYubiKey] = useState(false);
  const unlock = useSecretAction((password: string, secretKey: string | null, hardware: boolean) =>
    hardware ? backend.hardwareKeyUnlock(password) : backend.vaultUnlock(password, secretKey),
  );
  const wrongPassword =
    unlock.error instanceof BackendError && unlock.error.code === "wrong_password";
  const wrongPasswordText = keyShown
    ? t`Wrong master password or Secret Key.`
    : t`Wrong master password.`;
  const passwordRef = useRef<HTMLInputElement>(null);
  const errorId = useId();
  const form = useAppForm({
    defaultValues: { password: "", secretKey: "" },
    validators: { onChange: unlockSchema },
    onSubmit: async ({ value, formApi }) => {
      const { password, secretKey } = unlockSchema.parse(value);
      setYubiKey(false);
      const result = await unlock.run(password, secretKey || null, false);
      formApi.reset();
      if (result.ok) {
        refreshLockScreen(client);
        return;
      }
      // The key field stays once asked for, so a later wrong password keeps it in the message.
      if (result.error instanceof BackendError && result.error.code === "secret_key_required")
        setKeyShown(true);
      passwordRef.current?.focus();
    },
  });

  return {
    form,
    keyShown,
    showKey: () => setKeyShown(true),
    passwordRef,
    errorId,
    pending: unlock.pending,
    error: unlock.error,
    errorMessage: wrongPassword ? wrongPasswordText : undefined,
    touching: yubikey && unlock.pending,
    async submitYubiKey() {
      const password = form.getFieldValue("password");
      if (unlock.pending) return;
      if (!password) {
        passwordRef.current?.focus();
        return;
      }
      setYubiKey(true);
      form.reset();
      const result = await unlock.run(password, null, true);
      if (result.ok) refreshLockScreen(client);
      else passwordRef.current?.focus();
    },
    submit(e: FormEvent) {
      e.preventDefault();
      void form.handleSubmit();
    },
  };
}
