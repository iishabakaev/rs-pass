import { Plural, Trans } from "@lingui/react/macro";
import { useState } from "react";
import { PasswordConfirmDialog } from "@/components/PasswordConfirmDialog";
import { Button } from "@/components/ui/button";
import type { VaultRecreated } from "@/lib/backend";
import { useRecreateVault } from "../api/sharing";
import { useRoleOptions } from "../hooks/useRoles";

interface RecreateVaultProps {
  vault: string;
  name: string;
  /** Still frozen; once recreated (archived) only this session's result is shown. */
  canRecreate: boolean;
}

/** Owner frozen out of the vault with no other owner: the only way back is a new vault. */
export function RecreateVault({ vault, name, canRecreate }: RecreateVaultProps) {
  const [open, setOpen] = useState(false);
  const recreate = useRecreateVault(vault);
  if (!canRecreate && !recreate.data) return null;
  return (
    <section className="flex flex-col gap-2 rounded-lg border border-destructive p-3 text-sm">
      <p>
        <Trans>
          You can no longer change this vault: your Secret Key was changed on two devices at once,
          and no other owner can let you back in. Recreate it: a new vault with every item and its
          history, the other members invited again with their roles. This one stays read-only and
          stops syncing.
        </Trans>
      </p>
      {recreate.data ? (
        <RecreatedSummary result={recreate.data} />
      ) : (
        <Button variant="outline" className="self-start" onClick={() => setOpen(true)}>
          <Trans>Recreate vault…</Trans>
        </Button>
      )}
      <PasswordConfirmDialog
        open={open}
        onOpenChange={(next) => {
          setOpen(next);
          if (!next) recreate.reset();
        }}
        title={<Trans>Recreate {name}?</Trans>}
        description={
          <Trans>Members must join the new vault; until then they keep the old, frozen one.</Trans>
        }
        confirmLabel={<Trans>Recreate</Trans>}
        pending={recreate.isPending}
        error={recreate.error}
        onConfirm={(password) => recreate.mutate(password, { onSuccess: () => setOpen(false) })}
      />
    </section>
  );
}

function RecreatedSummary({ result }: { result: VaultRecreated }) {
  const roles = useRoleOptions();
  const items = result.items;
  return (
    <div role="status" className="flex flex-col gap-2">
      <p>
        <Plural value={items} one="Recreated with # item." other="Recreated with # items." />{" "}
        {result.server ? (
          <Trans>It syncs through the same server.</Trans>
        ) : (
          <Trans>Choose where it syncs in Settings → Sync before members can join.</Trans>
        )}
      </p>
      {result.invited.length > 0 && (
        <>
          <p>
            <Trans>
              Invited again; each joins the new vault and compares this safety number with you:
            </Trans>
          </p>
          <ul className="flex flex-col gap-1">
            {result.invited.map((m) => (
              <li key={m.key.key} className="flex justify-between gap-2">
                <span className="font-mono tabular-nums">{m.key.safety_number}</span>
                <span className="text-muted-foreground">
                  {roles.find((r) => r.value === m.role)?.label}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}
