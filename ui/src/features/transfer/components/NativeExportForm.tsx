import { Trans } from "@lingui/react/macro";
import type { ReactNode } from "react";
import { PasswordInput } from "@/components/PasswordInput";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { useExportPassword } from "../hooks/useExportPassword";

interface NativeExportFormProps {
  disabled: boolean;
  renderStrength?: (password: string) => ReactNode;
  /** Resolves `true` when the file was written; inputs are cleared then. */
  onExport: (password: string) => Promise<boolean>;
}

export function NativeExportForm({ disabled, renderStrength, onExport }: NativeExportFormProps) {
  const { password, repeat, setPassword, setRepeat, mismatch, submit } =
    useExportPassword(onExport);

  return (
    <form className="flex flex-col gap-4" onSubmit={submit}>
      <div className="flex w-72 flex-col gap-2">
        <Label htmlFor="export-password">
          <Trans>Export password</Trans>
        </Label>
        <PasswordInput
          id="export-password"
          autoComplete="new-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        {renderStrength?.(password)}
      </div>
      <RepeatPasswordField value={repeat} mismatch={mismatch} onChange={setRepeat} />
      <p className="text-xs text-muted-foreground">
        <Trans>
          The file opens on any rs-pass install with this password alone; the Secret Key is not
          needed.
        </Trans>
      </p>
      <Button
        type="submit"
        className="self-start"
        disabled={disabled || !password || password !== repeat}
      >
        <Trans>Export encrypted file…</Trans>
      </Button>
    </form>
  );
}

function RepeatPasswordField({
  value,
  mismatch,
  onChange,
}: {
  value: string;
  mismatch: boolean;
  onChange: (value: string) => void;
}) {
  return (
    <div className="flex w-72 flex-col gap-2">
      <Label htmlFor="export-repeat">
        <Trans>Repeat password</Trans>
      </Label>
      <PasswordInput
        id="export-repeat"
        autoComplete="new-password"
        value={value}
        aria-invalid={mismatch}
        onChange={(e) => onChange(e.target.value)}
      />
      {mismatch && (
        <p className="text-sm text-destructive">
          <Trans>Passwords do not match.</Trans>
        </p>
      )}
    </div>
  );
}
