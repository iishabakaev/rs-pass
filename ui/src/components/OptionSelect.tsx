import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

interface OptionSelectProps<T extends string | number> {
  labelledBy: string;
  value: T | undefined;
  /** `hint`: shown after the label in the list only, not in the chosen value. */
  options: { value: T; label: string; hint?: string }[];
  onChange: (value: T) => void;
  disabled?: boolean;
}

export function OptionSelect<T extends string | number>({
  labelledBy,
  value,
  options,
  onChange,
  disabled,
}: OptionSelectProps<T>) {
  return (
    <Select
      disabled={disabled}
      items={options}
      value={value ?? null}
      onValueChange={(v) => v !== null && onChange(v as T)}
    >
      <SelectTrigger aria-labelledby={labelledBy} className="w-full">
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {options.map((o) => (
          <SelectItem key={o.value} value={o.value}>
            {o.label}
            {o.hint && <span className="text-muted-foreground">{o.hint}</span>}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
