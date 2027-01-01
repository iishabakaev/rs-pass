import { Trans, useLingui } from "@lingui/react/macro";
import type { ReactNode } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Card, CardContent } from "@/components/ui/card";
import { useCreateVault } from "../hooks/useCreateVault";
import { EmergencyKitView } from "./EmergencyKitView";
import { VaultCardHeader } from "./VaultCardHeader";

interface CreateVaultFormProps {
  renderStrength?: (password: string) => ReactNode;
  /** The Emergency Kit is on screen: nothing else may navigate away until "Done". */
  onKitShown?: (shown: boolean) => void;
  /** After the kit; default: open the vault. */
  onDone?: () => void;
}

export function CreateVaultForm({ renderStrength, onKitShown, onDone }: CreateVaultFormProps) {
  const { t } = useLingui();
  const { form, kit, error, submit, closeKit } = useCreateVault(onKitShown, onDone);

  if (kit) return <EmergencyKitView kit={kit} onDone={closeKit} />;

  return (
    <Card className="w-full max-w-md">
      <VaultCardHeader
        title={<Trans>Create your vault</Trans>}
        description={
          <Trans>
            Your master password never leaves this device. Together with the Secret Key it encrypts
            everything.
          </Trans>
        }
      />
      <CardContent>
        <form className="flex flex-col gap-4" onSubmit={submit}>
          <form.AppField name="password">
            {(field) => (
              <div className="flex flex-col gap-2">
                <field.PasswordField
                  label={t`Master password`}
                  autoComplete="new-password"
                  autoFocus
                />
                {renderStrength?.(field.state.value)}
              </div>
            )}
          </form.AppField>
          <form.AppField name="confirm">
            {(field) => (
              <field.PasswordField label={t`Confirm password`} autoComplete="new-password" />
            )}
          </form.AppField>
          <ErrorText error={error} />
          <form.AppForm>
            <form.SubmitButton>
              <Trans>Create vault</Trans>
            </form.SubmitButton>
          </form.AppForm>
        </form>
      </CardContent>
    </Card>
  );
}
