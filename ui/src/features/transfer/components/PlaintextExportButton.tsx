import { Trans } from "@lingui/react/macro";
import { TriangleAlertIcon } from "lucide-react";
import { useState } from "react";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";

/** Plaintext (CSV, CXF) export needs an explicit acknowledgement and a second confirmation. */
export function PlaintextExportButton({
  format,
  disabled,
  onConfirm,
}: {
  format: "csv" | "cxf";
  disabled: boolean;
  onConfirm: () => void;
}) {
  const [understood, setUnderstood] = useState(false);
  return (
    <div className="flex flex-col gap-4">
      <PlaintextWarning format={format} />
      <Label className="flex items-center gap-2 font-normal">
        <Checkbox checked={understood} onCheckedChange={setUnderstood} />
        <Trans>I understand the file is unencrypted</Trans>
      </Label>
      <ConfirmPlaintextExport
        format={format}
        disabled={!understood || disabled}
        onConfirm={onConfirm}
      />
    </div>
  );
}

function PlaintextWarning({ format }: { format: "csv" | "cxf" }) {
  return (
    <div
      role="alert"
      className="flex gap-3 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-sm"
    >
      <TriangleAlertIcon aria-hidden className="mt-0.5 size-4 shrink-0 text-destructive" />
      <p>
        {format === "csv" ? (
          <Trans>
            CSV is NOT encrypted. Every password, note and secret field is written in plain text.
            Anyone who can read the file gets them all. Delete it right after importing it
            elsewhere.
          </Trans>
        ) : (
          <Trans>
            CXF is NOT encrypted. Every password, passkey, note and secret field is written in plain
            text. Anyone who can read the file gets them all. Delete it right after importing it
            elsewhere.
          </Trans>
        )}
      </p>
    </div>
  );
}

function ConfirmPlaintextExport({
  format,
  disabled,
  onConfirm,
}: {
  format: "csv" | "cxf";
  disabled: boolean;
  onConfirm: () => void;
}) {
  return (
    <AlertDialog>
      <AlertDialogTrigger
        render={
          <Button variant="outline" className="self-start text-destructive" disabled={disabled} />
        }
      >
        {format === "csv" ? (
          <Trans>Export unencrypted CSV…</Trans>
        ) : (
          <Trans>Export unencrypted CXF…</Trans>
        )}
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            <Trans>Write the unencrypted file?</Trans>
          </AlertDialogTitle>
          <AlertDialogDescription>
            <Trans>All secrets of all items will be readable by anyone with the file.</Trans>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>
            <Trans>Cancel</Trans>
          </AlertDialogCancel>
          <AlertDialogAction variant="destructive" onClick={onConfirm}>
            <Trans>Export</Trans>
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
