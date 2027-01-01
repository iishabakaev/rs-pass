import { Trans, useLingui } from "@lingui/react/macro";
import { useId, useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { useDirectorySupport, useSharingTransport } from "../api/sharing";
import { type InviteFlow, useInviteFlow } from "../hooks/useInviteFlow";
import { InviteLinkDialog } from "./InviteLinkDialog";
import { LookupMemberForm } from "./LookupMemberForm";
import { SafetyNumberCheck } from "./SafetyNumberCheck";

/** Owners only. */
export function InviteForm({ vault }: { vault: string }) {
  const id = useId();
  const flow = useInviteFlow(vault);
  const [lookup, setLookup] = useState(false);
  const { data: transport } = useSharingTransport(vault);
  const { data: directory } = useDirectorySupport(vault, transport?.server ?? null);
  return (
    <section aria-labelledby={`${id}-title`} className="flex flex-col gap-2">
      <h3 id={`${id}-title`} className="font-medium">
        <Trans>Invite a member</Trans>
      </h3>
      {transport?.p2p && <InviteLinkDialog vault={vault} />}
      <p className="text-muted-foreground">
        <Trans>
          You can also verify a member key. Folder or server invitations are published on the next
          sync. For Direct, pair the invited member after verifying their key.
        </Trans>
      </p>
      {flow.checked ? (
        <SafetyNumberCheck flow={flow} />
      ) : lookup && directory ? (
        <LookupMemberForm
          vault={vault}
          onBack={() => setLookup(false)}
          onFound={(member) => {
            flow.acceptCandidate(member);
            setLookup(false);
          }}
        />
      ) : (
        <>
          <MemberKeyForm id={id} flow={flow} />
          {directory && (
            <Button
              type="button"
              variant="outline"
              className="self-start"
              disabled={flow.check.isPending}
              onClick={() => setLookup(true)}
            >
              <Trans>Find member by email</Trans>
            </Button>
          )}
        </>
      )}
      <p role="status" className="text-sm">
        {flow.invited && <Trans>Invited. The invite is published on the next sync.</Trans>}
      </p>
    </section>
  );
}

function MemberKeyForm({ id, flow }: { id: string; flow: InviteFlow }) {
  const { t } = useLingui();
  return (
    <form
      className="flex flex-col gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        flow.runCheck();
      }}
    >
      <Label htmlFor={`${id}-key`}>{t`Member key`}</Label>
      <Textarea
        id={`${id}-key`}
        aria-describedby={`${id}-hint`}
        className="font-mono break-all"
        rows={3}
        autoComplete="off"
        spellCheck={false}
        placeholder="rsmk1-…"
        value={flow.text}
        onChange={(e) => flow.setText(e.target.value)}
      />
      <p id={`${id}-hint`} className="text-xs text-muted-foreground">
        <Trans>The person finds their member key in Settings → Account.</Trans>
      </p>
      <ErrorText error={flow.check.error} />
      <Button
        type="submit"
        className="self-start"
        disabled={!flow.text.trim() || flow.check.isPending}
      >
        <Trans>Check key</Trans>
      </Button>
    </form>
  );
}
