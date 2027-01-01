import { Trans, useLingui } from "@lingui/react/macro";
import { LockKeyholeOpenIcon } from "lucide-react";
import type { ReactNode } from "react";
import { ErrorText } from "@/components/ErrorText";
import { withForm } from "@/components/form/app-form";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { useUnlock } from "../hooks/useUnlock";
import { ForgotPasswordReset } from "./ForgotPasswordReset";
import { VaultCardHeader } from "./VaultCardHeader";

/** `biometric`: biometric unlock action from its feature, composed by the app shell. */
export function UnlockForm({ biometric, yubikey }: { biometric?: ReactNode; yubikey?: boolean }) {
  const { t } = useLingui();
  const {
    form,
    keyShown,
    showKey,
    passwordRef,
    errorId,
    pending,
    error,
    errorMessage,
    submit,
    submitYubiKey,
    touching,
  } = useUnlock();

  return (
    <Card className="w-full max-w-sm">
      <VaultCardHeader
        title={<Trans>Unlock vault</Trans>}
        description={<Trans>Enter your master password.</Trans>}
      />
      <CardContent>
        <form className="flex flex-col gap-4" onSubmit={submit}>
          <form.AppField name="password">
            {(field) => (
              <field.PasswordField
                label={t`Master password`}
                autoComplete="current-password"
                autoFocus
                ref={passwordRef}
                aria-describedby={error ? errorId : undefined}
              />
            )}
          </form.AppField>
          <ErrorText id={errorId} error={error} message={errorMessage} />
          <SecretKeyEntry form={form} shown={keyShown} onShow={showKey} />
          <Button type="submit" disabled={pending}>
            <LockKeyholeOpenIcon />
            <Trans>Unlock</Trans>
          </Button>
          {yubikey && (
            <Button type="button" variant="outline" disabled={pending} onClick={submitYubiKey}>
              <Trans>Unlock with YubiKey</Trans>
            </Button>
          )}
          {touching && (
            <p role="status" className="text-sm text-muted-foreground">
              <Trans>Connect your YubiKey and touch it when it flashes.</Trans>
            </p>
          )}
          {biometric}
        </form>
        <ForgotPasswordReset />
      </CardContent>
    </Card>
  );
}

/** Secret Key field on a new device; a link to show it until then. */
const SecretKeyEntry = withForm({
  defaultValues: { password: "", secretKey: "" },
  props: { shown: false, onShow: () => {} },
  render: function Render({ form, shown, onShow }) {
    const { t } = useLingui();
    return shown ? (
      <form.AppField name="secretKey">
        {(field) => (
          <field.TextField
            label={t`Secret Key`}
            autoComplete="off"
            spellCheck={false}
            className="font-mono"
          />
        )}
      </form.AppField>
    ) : (
      <Button variant="link" className="self-start px-0" onClick={onShow}>
        <Trans>New device? Enter Secret Key</Trans>
      </Button>
    );
  },
});
