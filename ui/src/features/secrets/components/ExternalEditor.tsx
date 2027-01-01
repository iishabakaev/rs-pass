import { Trans } from "@lingui/react/macro";
import { useId } from "react";
import { Button } from "@/components/ui/button";
import { FieldError } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import type { SecretFileEditor } from "@/lib/backend";
import { useEditorForm } from "../hooks/useEditorForm";

export function ExternalEditor({
  disabled,
  onEdit,
  onChange,
}: {
  disabled: boolean;
  onEdit: (editor: SecretFileEditor) => void;
  onChange: () => void;
}) {
  const id = useId();
  const form = useEditorForm(disabled, onEdit);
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
        <Trans>Edit with external editor</Trans>
      </h3>
      <p className="text-muted-foreground" id={`${id}-help`}>
        <Trans>
          Choose a trusted graphical editor that waits until editing finishes, using its --wait mode
          when needed. Enter an absolute executable path and one literal argument per line. Blank
          lines are ignored. No shell expansion; the private temporary path is appended last. On
          Windows, use an .exe file; scripts are refused. Control and invisible characters are
          refused. These settings are never saved.
        </Trans>
      </p>
      <form.Field name="program">
        {(field) => (
          <div className="flex flex-col gap-2">
            <Label htmlFor={`${id}-program`}>
              <Trans>Editor executable</Trans>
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
              <Trans>Editor arguments</Trans>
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
          Paste the complete user or service public-key list from a trusted source to retain those
          recipients. The source must match exactly this vault and those keys; a blank list accepts
          only this vault. Before any file is read, the native confirmation shows every fingerprint,
          the executable and every argument. Compare every key. Reference switches do not apply;
          references stay literal. Saves a new encrypted destination, leaving the source unchanged.
        </Trans>
      </p>
      <p className="text-muted-foreground">
        <Trans>
          Editing keeps the file identity and data key; unchanged values keep their ciphertext. With
          user recipients, only the supplied keys and this vault receive fresh wraps. Holders of an
          old file key can still decrypt edited values. Rotate the file key and exposed credentials
          separately when revoking access.
        </Trans>
      </p>
      <p className="text-muted-foreground">
        <Trans>
          The editor receives a private temporary plaintext file. Configure its backups, swap and
          cloud uploads safely. Locking or 30 minutes cancels saving and stops the direct process.
          The app attempts to remove its temporary directory before saving, but OS or editor file
          locks may prevent cleanup and saving. It cannot remove copies elsewhere, stop detached
          processes or guarantee cleanup after a crash. Other processes of your OS user can read the
          plaintext.
        </Trans>
      </p>
      <Button type="submit" variant="outline" className="self-start" disabled={disabled}>
        <Trans>Edit encrypted file…</Trans>
      </Button>
    </form>
  );
}
