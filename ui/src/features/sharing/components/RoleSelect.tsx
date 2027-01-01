import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { MemberRole } from "@/lib/backend";
import { useRoleOptions } from "../hooks/useRoles";

interface RoleSelectProps {
  value: MemberRole;
  onChange: (role: MemberRole) => void;
  disabled?: boolean;
  "aria-label"?: string;
  "aria-labelledby"?: string;
}

export function RoleSelect({ value, onChange, disabled, ...name }: RoleSelectProps) {
  const options = useRoleOptions();
  return (
    <Select
      items={options}
      value={value}
      disabled={disabled}
      onValueChange={(v) => v !== null && onChange(v as MemberRole)}
    >
      <SelectTrigger {...name} className="w-32">
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {options.map((o) => (
          <SelectItem key={o.value} value={o.value}>
            {o.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
