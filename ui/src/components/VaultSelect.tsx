import { useLingui } from "@lingui/react/macro";
import { useId } from "react";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { VaultSummary } from "@/lib/backend";

interface VaultSelectProps {
  label: string;
  vaults: VaultSummary[];
  value: string | undefined;
  onChange: (id: string) => void;
  disabled?: boolean;
}

/** Labelled vault picker; callers render it only when the account has several vaults. Shared
 * vaults say so. */
export function VaultSelect({ label, vaults, value, onChange, disabled }: VaultSelectProps) {
  const { t } = useLingui();
  const labelId = useId();
  const items = vaults.map((v) => ({
    value: v.id,
    label: v.shared ? t`${v.name} (shared)` : v.name,
  }));
  return (
    <div className="flex flex-col gap-2">
      <Label id={labelId}>{label}</Label>
      <Select
        disabled={disabled}
        items={items}
        value={value ?? null}
        onValueChange={(v) => typeof v === "string" && onChange(v)}
      >
        <SelectTrigger aria-labelledby={labelId} className="w-full">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {items.map((o) => (
            <SelectItem key={o.value} value={o.value}>
              {o.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}
