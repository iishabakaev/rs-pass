import { Trans } from "@lingui/react/macro";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import type { VaultSummary } from "@/lib/backend";

interface VaultChecklistProps {
  vaults: VaultSummary[];
  selected: string[];
  onChange: (ids: string[]) => void;
}

/** Which vaults a setup applies to, with "Select all". */
export function VaultChecklist({ vaults, selected, onChange }: VaultChecklistProps) {
  const all = selected.length === vaults.length;
  return (
    <fieldset className="flex flex-col gap-2">
      <legend className="mb-2 text-sm font-medium">
        <Trans>Vaults to set up</Trans>
      </legend>
      <Label className="flex items-center gap-2 font-normal">
        <Checkbox
          checked={all}
          indeterminate={!all && selected.length > 0}
          onCheckedChange={(on) => onChange(on ? vaults.map((v) => v.id) : [])}
        />
        <Trans>Select all</Trans>
      </Label>
      <ul className="flex flex-col gap-2 pl-6">
        {vaults.map((v) => (
          <li key={v.id}>
            <Label className="flex items-center gap-2 font-normal break-words">
              <Checkbox
                checked={selected.includes(v.id)}
                onCheckedChange={(on) =>
                  onChange(on ? [...selected, v.id] : selected.filter((id) => id !== v.id))
                }
              />
              {v.name}
            </Label>
          </li>
        ))}
      </ul>
    </fieldset>
  );
}
