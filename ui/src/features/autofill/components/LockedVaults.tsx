import { Trans, useLingui } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { useVaultList } from "@/lib/vaults";
import { useSetVaultSuggestLocked } from "../api/autofill";

/** Which vaults "Suggest while locked" covers on this device; logins can opt out one by one. */
export function LockedVaults() {
  const { t } = useLingui();
  const vaults = useVaultList();
  const set = useSetVaultSuggestLocked();
  if (vaults.length < 2) return null;
  return (
    <fieldset className="flex flex-col gap-2">
      <legend className="mb-1 text-sm font-medium">
        <Trans>Vaults suggested while locked</Trans>
      </legend>
      {vaults.map((v) => (
        <Label key={v.id} className="flex items-center justify-between gap-4 font-normal">
          <span className="min-w-0 truncate">{v.name}</span>
          <Switch
            aria-label={t`Suggest ${v.name} while locked`}
            checked={v.suggest_while_locked}
            disabled={set.isPending}
            onCheckedChange={(enabled) => set.mutate({ vault: v.id, enabled })}
          />
        </Label>
      ))}
      <p className="text-xs text-muted-foreground">
        <Trans>A single login can opt out too: edit it and turn on “Hide while locked”.</Trans>
      </p>
      <ErrorText error={set.error} />
    </fieldset>
  );
}
