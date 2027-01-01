import { Trans } from "@lingui/react/macro";
import { type ReactNode, useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { MasterPasswordInput } from "@/components/MasterPasswordInput";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

interface PasswordConfirmDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: ReactNode;
  description: ReactNode;
  confirmLabel: ReactNode;
  destructive?: boolean;
  pending: boolean;
  error: unknown;
  onConfirm: (masterPassword: string) => void;
}

/** Membership changes: confirmed with the master password, never by a click alone. */
export function PasswordConfirmDialog(props: PasswordConfirmDialogProps) {
  const [password, setPassword] = useState("");
  const close = (open: boolean) => {
    if (!open) setPassword("");
    props.onOpenChange(open);
  };
  return (
    <Dialog open={props.open} onOpenChange={close}>
      <DialogContent>
        <form
          className="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            props.onConfirm(password);
          }}
        >
          <DialogHeader>
            <DialogTitle>{props.title}</DialogTitle>
            <DialogDescription>{props.description}</DialogDescription>
          </DialogHeader>
          <MasterPasswordInput value={password} onChange={setPassword} autoFocus />
          <ErrorText error={props.error} />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => close(false)}>
              <Trans>Cancel</Trans>
            </Button>
            <Button
              type="submit"
              variant={props.destructive ? "destructive" : "default"}
              disabled={!password || props.pending}
            >
              {props.confirmLabel}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
