import { Trans, useLingui } from "@lingui/react/macro";
import { useRef, useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { PasswordInput } from "@/components/PasswordInput";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { backend } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";
import { useHardwareKeyStatus, useRefreshHardwareKeyStatus } from "../api/hardware-key";

export function HardwareKeySetting() {
  const { data: status, error } = useHardwareKeyStatus();
  const refresh = useRefreshHardwareKeyStatus();
  const [slot, setSlot] = useState(2);
  const [open, setOpen] = useState(false);
  const enrolled = status?.slot != null || Boolean(status?.stale);

  return (
    <div className="flex flex-col gap-2 px-4 py-3">
      <p className="text-sm font-medium">
        <Trans>YubiKey</Trans>
      </p>
      <p className="text-xs text-muted-foreground">
        {status?.stale ? (
          <Trans>This enrollment needs replacement.</Trans>
        ) : (
          <Trans>Use a YubiKey and your master password to unlock on this device.</Trans>
        )}
      </p>
      <div className="flex flex-wrap items-center gap-3">
        {status && !enrolled && (
          <label className="flex items-center gap-2 text-sm">
            <Trans>Challenge-response slot</Trans>
            <select
              className="rounded border bg-background px-2 py-1"
              value={slot}
              onChange={(event) => setSlot(Number(event.currentTarget.value))}
            >
              <option value={1}>1</option>
              <option value={2}>2</option>
            </select>
          </label>
        )}
        <Button type="button" variant="outline" disabled={!status} onClick={() => setOpen(true)}>
          <ActionLabel enrolled={enrolled} />
        </Button>
      </div>
      <ErrorText error={error} />
      {open && (
        <HardwareKeyDialog
          enrolled={enrolled}
          slot={slot}
          close={() => setOpen(false)}
          onSaved={refresh}
        />
      )}
    </div>
  );
}

function ActionLabel({ enrolled }: { enrolled: boolean }) {
  return enrolled ? <Trans>Remove YubiKey</Trans> : <Trans>Add YubiKey</Trans>;
}

function HardwareKeyDialog({
  enrolled,
  slot,
  close,
  onSaved,
}: {
  enrolled: boolean;
  slot: number;
  close: () => void;
  onSaved: () => Promise<unknown>;
}) {
  const { t } = useLingui();
  const passwordInput = useRef<HTMLInputElement>(null);
  const action = useSecretAction((password: string) =>
    enrolled ? backend.hardwareKeyRemove(password) : backend.hardwareKeyEnroll(password, slot),
  );
  return (
    <Dialog open onOpenChange={(next) => !next && !action.pending && close()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            <ActionLabel enrolled={enrolled} />
          </DialogTitle>
          <DialogDescription>
            {enrolled ? (
              <Trans>You can still unlock with your master password and Secret Key.</Trans>
            ) : (
              <Trans>
                Connect one YubiKey with a configured HMAC-SHA1 challenge-response slot. Touch it
                when it flashes.
              </Trans>
            )}
          </DialogDescription>
        </DialogHeader>
        <form
          className="flex flex-col gap-4"
          onSubmit={async (event) => {
            event.preventDefault();
            const input = passwordInput.current;
            if (!input?.value || action.pending) return;
            const password = input.value;
            input.value = "";
            if ((await action.run(password)).ok) {
              close();
              await onSaved();
            } else input.focus();
          }}
        >
          <PasswordInput
            ref={passwordInput}
            aria-label={t`Master password`}
            autoComplete="current-password"
            autoFocus
            required
          />
          <ErrorText error={action.error} />
          <Button
            type="submit"
            variant={enrolled ? "destructive" : "default"}
            disabled={action.pending}
          >
            <ActionLabel enrolled={enrolled} />
          </Button>
        </form>
      </DialogContent>
    </Dialog>
  );
}
