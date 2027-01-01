import { Trans } from "@lingui/react/macro";
import { useId } from "react";
import { Button } from "@/components/ui/button";
import { FieldError } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import type { SecretFileCommand } from "@/lib/backend";
import { useEditorForm } from "../hooks/useEditorForm";

export function EnvironmentCommand({
  disabled,
  onRun,
  onChange,
}: {
  disabled: boolean;
  onRun: (command: SecretFileCommand) => void;
  onChange: () => void;
}) {
  const id = useId();
  const form = useEditorForm(disabled, onRun);
  return (
    <form
      className="flex flex-col gap-3 rounded-md border p-3"
      aria-labelledby={`${id}-title`}
      onSubmit={(event) => {
        event.preventDefault();
        void form.handleSubmit();
      }}
    >
      <h3 id={`${id}-title`} className="font-medium">
        <Trans>Run with environment</Trans>
      </h3>
      <p className="text-muted-foreground" id={`${id}-help`}>
        <Trans>
          Use a trusted command and a structured encrypted file. Top-level scalar values become its
          environment; nested values and INI sections are skipped. Whole-file input is unsupported.
          Enter an absolute executable path and one literal argument per line; blank lines are
          ignored. No shell expansion. On Windows, use an .exe file. These settings are never saved.
        </Trans>
      </p>
      <form.Field name="program">
        {(field) => (
          <div className="flex flex-col gap-2">
            <Label htmlFor={`${id}-program`}>
              <Trans>Command executable</Trans>
            </Label>
            <Input
              id={`${id}-program`}
              value={field.state.value}
              aria-describedby={`${id}-help ${id}-program-error`}
              aria-invalid={field.state.meta.errors.length > 0}
              autoComplete="off"
              spellCheck={false}
              disabled={disabled}
              onBlur={field.handleBlur}
              onChange={(event) => {
                onChange();
                field.handleChange(event.target.value);
              }}
            />
            <FieldError id={`${id}-program-error`} errors={field.state.meta.errors} />
          </div>
        )}
      </form.Field>
      <form.Field name="arguments">
        {(field) => (
          <div className="flex flex-col gap-2">
            <Label htmlFor={`${id}-arguments`}>
              <Trans>Command arguments</Trans>
            </Label>
            <Textarea
              id={`${id}-arguments`}
              value={field.state.value}
              aria-describedby={`${id}-arguments-help ${id}-arguments-error`}
              aria-invalid={field.state.meta.errors.length > 0}
              rows={2}
              className="max-h-48 break-all font-mono text-sm"
              autoComplete="off"
              spellCheck={false}
              disabled={disabled}
              onBlur={field.handleBlur}
              onChange={(event) => {
                onChange();
                field.handleChange(event.target.value);
              }}
            />
            <p id={`${id}-arguments-help`} className="text-muted-foreground">
              <Trans>
                Optional. At most 16 arguments and 4096 UTF-8 bytes including the executable.
              </Trans>
            </p>
            <FieldError id={`${id}-arguments-error`} errors={field.state.meta.errors} />
          </div>
        )}
      </form.Field>
      <p className="text-muted-foreground">
        <Trans>
          Pick the encrypted file and working directory, then approve the exact command, directory
          and reference permissions in a native dialog. Reference switches apply; additional
          encryption recipients and editor settings do not. No plaintext file is created. The child
          receives no inherited service token or terminal input/output. Output is not shown here.
        </Trans>
      </p>
      <p className="text-muted-foreground">
        <Trans>
          The command can copy or transmit its secrets. Locking or 30 minutes stops the direct
          child, but cannot revoke copies or stop descendants. A crash may leave processes running.
          Trust the executable, scripts, libraries and inherited environment; another process of
          your OS user may read the values. Interactive terminal commands are unsuitable.
        </Trans>
      </p>
      <Button type="submit" variant="outline" className="self-start" disabled={disabled}>
        <Trans>Run with environment…</Trans>
      </Button>
    </form>
  );
}
