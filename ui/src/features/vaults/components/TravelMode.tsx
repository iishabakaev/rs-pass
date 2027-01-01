import { Trans } from "@lingui/react/macro";
import { useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { PasswordConfirmDialog } from "@/components/PasswordConfirmDialog";
import { Button } from "@/components/ui/button";
import type { VaultSummary } from "@/lib/backend";
import { useSetTravel, useTravelActive } from "../api/activity-travel";

export function TravelMode({ vaults }: { vaults: VaultSummary[] }) {
  const active = useTravelActive();
  const change = useSetTravel();
  const [ids, setIds] = useState<string[]>([]);
  const [confirming, setConfirming] = useState(false);
  const options = vaults;
  const chosen = options.filter((v) => ids.includes(v.id)).map((v) => v.id);
  return (
    <div className="space-y-3 border-t px-4 py-3">
      <h3 className="font-medium">
        <Trans>Travel mode</Trans>
      </h3>
      <ErrorText error={active.error} />
      {active.data === true && (
        <p className="text-sm">
          <Trans>Selected vaults are hidden on this device.</Trans>
        </p>
      )}
      {active.data === false && (
        <fieldset className="space-y-2">
          <legend className="text-sm text-muted-foreground">
            <Trans>Select vaults to hide on this device.</Trans>
          </legend>
          {options.map((vault) => (
            <label key={vault.id} className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={ids.includes(vault.id)}
                onChange={(event) => {
                  const checked = event.currentTarget.checked;
                  setIds((selected) =>
                    checked ? [...selected, vault.id] : selected.filter((id) => id !== vault.id),
                  );
                }}
              />
              {vault.name}
            </label>
          ))}
        </fieldset>
      )}
      {active.data !== undefined && (
        <Button
          type="button"
          variant="outline"
          disabled={!active.data && !chosen.length}
          onClick={() => setConfirming(true)}
        >
          {active.data ? <Trans>End travel mode</Trans> : <Trans>Start travel mode</Trans>}
        </Button>
      )}
      <PasswordConfirmDialog
        open={confirming}
        onOpenChange={(open) => {
          setConfirming(open);
          if (!open) change.reset();
        }}
        title={active.data ? <Trans>End travel mode?</Trans> : <Trans>Start travel mode?</Trans>}
        description={
          active.data ? (
            <Trans>
              Enter your master password to restore access to the selected vaults. The app will
              lock.
            </Trans>
          ) : (
            <Trans>
              Enter your master password to hide the selected vaults in rs-pass. Their encrypted
              files stay on this device. The app will lock.
            </Trans>
          )
        }
        confirmLabel={
          active.data ? <Trans>Restore access</Trans> : <Trans>Hide selected vaults</Trans>
        }
        pending={change.isPending}
        error={change.error}
        onConfirm={(password) =>
          change.mutate(
            { ids: active.data ? [] : chosen, password },
            {
              onSuccess: () => {
                setConfirming(false);
                setIds([]);
              },
            },
          )
        }
      />
    </div>
  );
}
