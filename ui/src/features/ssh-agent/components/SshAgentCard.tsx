import { Trans } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { Section } from "@/components/Section";
import { SectionContent } from "@/components/SectionContent";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { useSetSshAgentEnabled, useSshAgentStatus } from "../api/ssh-agent";
import { SignatureVerification } from "./SignatureVerification";
import { SshAgentSocket } from "./SshAgentSocket";
import { SshKeyList } from "./SshKeyList";

export function SshAgentCard() {
  const { data: status, error } = useSshAgentStatus();
  const setEnabled = useSetSshAgentEnabled();

  return (
    <Section
      title={<Trans>SSH agent</Trans>}
      description={
        <Trans>
          Serves your SSH keys to ssh and git. Every signature asks for approval; while the vault is
          locked, keys are listed and signing asks you to unlock.
        </Trans>
      }
    >
      <SectionContent>
        <ErrorText error={error ?? setEnabled.error} />
        <Label className="flex items-center justify-between font-normal">
          <Trans>Use rs-pass as SSH agent on this device</Trans>
          <Switch
            checked={Boolean(status?.enabled)}
            disabled={!status || setEnabled.isPending}
            onCheckedChange={(enabled) => setEnabled.mutate(enabled)}
          />
        </Label>
        {status?.enabled && <SignatureVerification status={status} />}
        {status?.enabled && <SshAgentSocket socket={status.socket} envLine={status.env_line} />}
        {status?.enabled && <SshKeyList keys={status.keys} />}
      </SectionContent>
    </Section>
  );
}
