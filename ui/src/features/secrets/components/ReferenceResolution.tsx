import { Trans } from "@lingui/react/macro";
import { useId } from "react";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";

interface Props {
  resolve: boolean;
  crossVault: boolean;
  disabled: boolean;
  onResolveChange: (checked: boolean) => void;
  onCrossVaultChange: (checked: boolean) => void;
}

export function ReferenceResolution({
  resolve,
  crossVault,
  disabled,
  onResolveChange,
  onCrossVaultChange,
}: Props) {
  const resolveId = useId();
  const crossVaultId = useId();
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-col gap-2">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor={resolveId}>
            <Trans>Resolve references on decryption or execution</Trans>
          </Label>
          <Switch
            id={resolveId}
            aria-describedby={`${resolveId}-help`}
            checked={resolve}
            disabled={disabled}
            onCheckedChange={onResolveChange}
          />
        </div>
        <p id={`${resolveId}-help`} className="text-muted-foreground">
          <Trans>
            Only enable for a file you trust: its output can include additional vault secrets. Reads
            the selected vault's local copy without syncing; sync first for fresh values. Uses its
            full vault UUID or -, an item UUID or unique exact title, and a stored scalar field,
            notes, body or custom:UUID. Use custom-label:Label for a unique exact custom field
            label, including fields without UUIDs. Labels are case-sensitive; renaming breaks the
            reference. Select a stored login URL with urls[0] or an SSH host with hosts[0]; indices
            start at zero and follow the local list order. No fuzzy matches, bare lists or one-time
            codes. Maximum 4096 reference values across all vaults. Any unresolved reference refuses
            the whole file. Off keeps references unchanged; encryption and rotation always keep them
            unchanged.
          </Trans>
        </p>
      </div>
      <div className="flex flex-col gap-2">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor={crossVaultId}>
            <Trans>Allow references to other local vaults</Trans>
          </Label>
          <Switch
            id={crossVaultId}
            aria-describedby={`${crossVaultId}-help`}
            checked={crossVault}
            disabled={disabled || !resolve}
            onCheckedChange={onCrossVaultChange}
          />
        </div>
        <p id={`${crossVaultId}-help`} className="text-muted-foreground">
          <Trans>
            Only enable if you trust this file to export secrets from any vault currently open in
            this account, including shared vaults. An explicit full vault UUID selects another local
            vault; - still means the selected vault. No vault is opened, joined or synced.
            References to other archived or unavailable vaults are refused. This permission does not
            add file recipients or decryption keys. Turning resolution off, changing the selected
            vault or closing this panel clears it.
          </Trans>
        </p>
      </div>
    </div>
  );
}
