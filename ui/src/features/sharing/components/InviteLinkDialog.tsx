import { Trans, useLingui } from "@lingui/react/macro";
import { useId, useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { PasswordInput } from "@/components/PasswordInput";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { useClipboard } from "@/lib/clipboard";
import { useDirectInvitation } from "../hooks/useDirectInvitation";
import { RoleSelect } from "./RoleSelect";

export function InviteLinkDialog({ vault }: { vault: string }) {
  const [open, setOpen] = useState(false);
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger render={<Button type="button" variant="outline" className="self-start" />}>
        <Trans>Invite by QR or link</Trans>
      </DialogTrigger>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-md">
        <DialogHeader>
          <DialogTitle>
            <Trans>Invite by QR or link</Trans>
          </DialogTitle>
          <DialogDescription>
            <Trans>Both devices must be online and able to connect through Direct sync.</Trans>
          </DialogDescription>
        </DialogHeader>
        {open && <InvitationSteps vault={vault} />}
      </DialogContent>
    </Dialog>
  );
}

function InvitationSteps({ vault }: { vault: string }) {
  const { t } = useLingui();
  const id = useId();
  const flow = useDirectInvitation(vault);
  const { copyValue } = useClipboard();
  if (flow.offer) {
    const { qr, text, typed_code } = flow.offer;
    return (
      <div className="flex flex-col items-center gap-3">
        <img src={qr} alt={t`Invitation QR code`} className="size-56 rounded bg-white p-2" />
        <Button type="button" variant="outline" onClick={() => copyValue(text)}>
          <Trans>Copy invitation link</Trans>
        </Button>
        <p className="text-center text-sm">
          <Trans>
            Share this one-time code separately. The invitation expires after five minutes.
          </Trans>
        </p>
        <code className="select-all font-mono text-xl tracking-wide">{typed_code}</code>
      </div>
    );
  }
  if (flow.event) {
    return (
      <div role="status" className="flex flex-col gap-2">
        {flow.event.state === "code" && (
          <>
            <p className="font-mono text-3xl tracking-widest">{flow.event.code}</p>
            <Trans>
              Compare this code with the recipient before approving in the system dialog.
            </Trans>
          </>
        )}
        {flow.event.state === "paired" && (
          <Trans>Member joined. Sync continues on both devices.</Trans>
        )}
        <ErrorText error={flow.error} />
      </div>
    );
  }
  return (
    <form
      className="flex flex-col gap-3"
      onSubmit={(event) => {
        event.preventDefault();
        const form = event.currentTarget;
        const password = new FormData(form).get("password")?.toString() ?? "";
        form.reset();
        void flow.start(password);
      }}
    >
      <p id={`${id}-role`} className="text-sm font-medium">
        <Trans>Role</Trans>
      </p>
      <RoleSelect
        aria-labelledby={`${id}-role`}
        value={flow.role}
        onChange={flow.setRole}
        disabled={flow.pending}
      />
      <Label htmlFor={id}>{t`Master password`}</Label>
      <PasswordInput id={id} name="password" required autoComplete="current-password" />
      <Button type="submit" disabled={flow.pending}>
        <Trans>Create invitation</Trans>
      </Button>
      <ErrorText error={flow.error} />
    </form>
  );
}
