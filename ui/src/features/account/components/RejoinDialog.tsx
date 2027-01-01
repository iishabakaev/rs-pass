import { Trans, useLingui } from "@lingui/react/macro";
import type { FormEvent } from "react";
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
import type { RejoinResult } from "@/lib/backend";
import { useRejoinDialog } from "../hooks/useRejoinDialog";
import { RejoinSummary } from "./RejoinSummary";

/** Master password + new Secret Key; vaults are re-created from their folder or server. */
export function RejoinDialog() {
  const { rejoin, open, setOpen, result, finish, ...form } = useRejoinDialog();

  return (
    <Dialog
      open={open}
      onOpenChange={(next) =>
        next ? setOpen(true) : result ? finish() : !rejoin.pending && setOpen(false)
      }
    >
      <DialogTrigger render={<Button size="sm" />}>
        <Trans>Join again…</Trans>
      </DialogTrigger>
      <DialogContent showCloseButton={!rejoin.pending}>
        {result ? (
          <RejoinDone result={result} onDone={finish} />
        ) : (
          <RejoinForm {...form} error={rejoin.error} pending={rejoin.pending} />
        )}
      </DialogContent>
    </Dialog>
  );
}

function RejoinDone({ result, onDone }: { result: RejoinResult; onDone: () => void }) {
  return (
    <>
      <DialogHeader>
        <DialogTitle>
          <Trans>Joined again</Trans>
        </DialogTitle>
      </DialogHeader>
      <RejoinSummary result={result} />
      <Button onClick={onDone}>
        <Trans>Done</Trans>
      </Button>
    </>
  );
}

interface RejoinFormProps {
  submit: (e: FormEvent<HTMLFormElement>) => void;
  error: unknown;
  pending: boolean;
}

function RejoinForm(props: RejoinFormProps) {
  const { submit, error, pending } = props;
  const { t } = useLingui();
  return (
    <form className="flex flex-col gap-4" onSubmit={submit}>
      <DialogHeader>
        <DialogTitle>
          <Trans>Join again with the new Secret Key</Trans>
        </DialogTitle>
        <DialogDescription>
          <Trans>
            Folder and server vaults join again. Local vaults are copied with their history. Keep
            the old files and kit. Direct-only vaults need separate pairing.
          </Trans>
        </DialogDescription>
      </DialogHeader>
      <div className="flex flex-col gap-2">
        <Label htmlFor="rejoin-password">{t`Master password`}</Label>
        <PasswordInput
          id="rejoin-password"
          autoComplete="current-password"
          name="password"
          required
        />
      </div>
      <div className="flex flex-col gap-2">
        <Label htmlFor="rejoin-key">{t`New Secret Key`}</Label>
        <PasswordInput
          id="rejoin-key"
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
          placeholder="RP1-XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX"
          name="key"
          required
        />
      </div>
      <ErrorText error={error} />
      <Button type="submit" disabled={pending}>
        {pending ? <Trans>Joining…</Trans> : <Trans>Join again</Trans>}
      </Button>
    </form>
  );
}
