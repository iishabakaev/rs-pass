import { Trans } from "@lingui/react/macro";
import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { PasswordConfirmDialog } from "@/components/PasswordConfirmDialog";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { backend, type SshAgentStatus } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";
import { sshAgentStatusKey } from "../api/ssh-agent";

export function SignatureVerification({ status }: { status: SshAgentStatus }) {
  const [next, setNext] = useState<boolean | null>(null);
  const client = useQueryClient();
  const change = useSecretAction((required: boolean, password: string) =>
    backend.sshAgentSetVerification(required, password),
  );
  if (!status.verification_available && !status.verification_required) return null;
  async function submit(password: string) {
    if (next === null) return;
    const result = await change.run(next, password);
    if (result.ok) {
      client.setQueryData(sshAgentStatusKey, result.value);
      setNext(null);
    }
  }
  return (
    <>
      <Label className="flex items-center justify-between font-normal">
        <Trans>Verify each SSH signature with Touch ID or Windows Hello</Trans>
        <Switch
          checked={status.verification_required}
          onCheckedChange={(checked) => {
            change.clearError();
            setNext(checked);
          }}
        />
      </Label>
      {next !== null && (
        <PasswordConfirmDialog
          open
          onOpenChange={(open) => {
            if (!open) setNext(null);
          }}
          title={
            next ? (
              <Trans>Require verification for SSH signatures?</Trans>
            ) : (
              <Trans>Turn off SSH signature verification?</Trans>
            )
          }
          description={
            next ? (
              <Trans>
                After you review each SSH request, the system will verify your identity. Remembered
                approvals expire.
              </Trans>
            ) : (
              <Trans>
                SSH requests will use the standard approval dialog. Enter your master password to
                confirm.
              </Trans>
            )
          }
          confirmLabel={next ? <Trans>Turn on</Trans> : <Trans>Turn off</Trans>}
          pending={change.pending}
          error={change.error}
          onConfirm={submit}
        />
      )}
    </>
  );
}
