import type { ReactNode } from "react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { TokenOnce } from "./TokenOnce";

interface Props {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Set once the form succeeded: the dialog shows it and stays open until done. */
  token: string | undefined;
  onClose: () => void;
  title: ReactNode;
  description: ReactNode;
  /** The form, shown until there is a token. */
  children: ReactNode;
}

/** A service account form that ends in its token, shown once. */
export function TokenOnceDialog({
  open,
  onOpenChange,
  token,
  onClose,
  title,
  description,
  children,
}: Props) {
  return (
    <Dialog open={open} onOpenChange={(next) => (next ? onOpenChange(true) : !token && onClose())}>
      <DialogContent showCloseButton={!token}>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        {token ? <TokenOnce token={token} onDone={onClose} /> : children}
      </DialogContent>
    </Dialog>
  );
}
