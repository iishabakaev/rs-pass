import { Trans, useLingui } from "@lingui/react/macro";
import { FileKeyIcon } from "lucide-react";
import type { ReactNode } from "react";
import { PasswordConfirmDialog } from "@/components/PasswordConfirmDialog";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog";
import type { EmergencyKit } from "@/lib/backend";
import { useShowKit } from "../hooks/useShowKit";

/** Master password, then the kit with this device's Secret Key, to print again. */
export function ShowKitDialog({
  renderKit,
}: {
  renderKit: (kit: EmergencyKit, onDone: () => void) => ReactNode;
}) {
  const { t } = useLingui();
  const { reveal, asking, setAsking, onAskingChange, confirm, kit, setKit, noKey } = useShowKit();
  return (
    <>
      <Button variant="outline" className="self-start" onClick={() => setAsking(true)}>
        <FileKeyIcon />
        <Trans>Show Emergency Kit…</Trans>
      </Button>
      <PasswordConfirmDialog
        open={asking}
        onOpenChange={onAskingChange}
        title={<Trans>Show your Emergency Kit?</Trans>}
        description={
          <Trans>
            It shows your Secret Key. Print it or write it down, and keep it somewhere safe.
          </Trans>
        }
        confirmLabel={<Trans>Show Emergency Kit</Trans>}
        pending={reveal.pending}
        error={noKey ? null : reveal.error}
        onConfirm={confirm}
      />
      {noKey && (
        <p role="alert" className="text-sm text-destructive">
          <Trans>
            This device does not store your Secret Key, so it cannot show the kit. Use your printed
            kit, or show it on a device where you unlock without typing the Secret Key.
          </Trans>
        </p>
      )}
      <Dialog open={kit !== null} onOpenChange={(open) => !open && setKit(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogTitle className="sr-only">{t`Emergency Kit`}</DialogTitle>
          {kit && renderKit(kit, () => setKit(null))}
        </DialogContent>
      </Dialog>
    </>
  );
}
