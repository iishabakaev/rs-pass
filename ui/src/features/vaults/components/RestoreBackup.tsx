import { Trans } from "@lingui/react/macro";
import { useState } from "react";
import { PasswordConfirmDialog } from "@/components/PasswordConfirmDialog";
import { Button } from "@/components/ui/button";
import { useRestoreVault } from "../api/vaults";

function Recovery({ status }: Pick<ReturnType<typeof useRestoreVault>, "status">) {
  if (!status) return <Trans>Could not check recovery. See Settings → Sync.</Trans>;
  return (
    <>
      {status.phase === "local" && <Trans>No sync source is configured.</Trans>}
      {status.phase === "pending" && <Trans>History check pending. See Settings → Sync.</Trans>}
      {status.phase === "waiting_for_peer" && (
        <Trans>Waiting for a paired Direct device to confirm this device’s history.</Trans>
      )}
      {status.phase === "checked" && <Trans>This device’s history has been checked.</Trans>}{" "}
      {status.has_errors && <Trans>Sync reported errors. Check Settings → Sync and retry.</Trans>}
    </>
  );
}

export function RestoreBackup() {
  const [open, setOpen] = useState(false);
  const restore = useRestoreVault();
  const { done } = restore;
  return (
    <div className="flex flex-col gap-2">
      <Button
        variant="outline"
        className="self-start"
        onClick={() => {
          restore.clearError();
          setOpen(true);
        }}
      >
        <Trans>Restore from backup…</Trans>
      </Button>
      <p role="status" className="text-sm">
        {done && (
          <>
            <Trans>Local file restored for {done.name}.</Trans>{" "}
            {done.kept && (
              <Trans>
                Keep <code className="break-all">{done.kept}</code>. It may be the only copy of
                unsent edits.
              </Trans>
            )}{" "}
            <Recovery status={restore.status} />
          </>
        )}
      </p>
      {open && (
        <PasswordConfirmDialog
          open
          onOpenChange={(next) => !restore.pending && setOpen(next)}
          title={<Trans>Restore a vault from a backup?</Trans>}
          description={
            <Trans>
              Make an independent backup of the current vault first. The file you choose replaces
              the local vault. Keep the original with the “.before-restore” suffix for edits you
              never sent. Sync can replay only shared changes, including permanent deletions.
            </Trans>
          }
          confirmLabel={<Trans>Choose backup…</Trans>}
          pending={restore.pending}
          error={restore.error}
          onConfirm={async (password) => {
            if (!restore.pending && (await restore.run(password)).ok) setOpen(false);
          }}
        />
      )}
    </div>
  );
}
