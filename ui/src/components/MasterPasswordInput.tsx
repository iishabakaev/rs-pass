import { Trans } from "@lingui/react/macro";
import { useId } from "react";
import { PasswordInput } from "@/components/PasswordInput";
import { Label } from "@/components/ui/label";

interface MasterPasswordInputProps {
  value: string;
  onChange: (value: string) => void;
  autoFocus?: boolean;
}

/** Re-entered master password for changes a script in this window must not make alone. */
export function MasterPasswordInput({ value, onChange, autoFocus }: MasterPasswordInputProps) {
  const id = useId();
  return (
    <div className="flex flex-col gap-2">
      <Label htmlFor={id}>
        <Trans>Master password</Trans>
      </Label>
      <PasswordInput
        id={id}
        autoComplete="current-password"
        autoFocus={autoFocus}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </div>
  );
}
