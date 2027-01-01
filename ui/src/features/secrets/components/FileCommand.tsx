import { Trans } from "@lingui/react/macro";
import { useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { FieldError } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import type { SecretFileCommand } from "@/lib/backend";
import { keyPlatform } from "@/lib/shortcuts";
import { useFileCommandForm } from "../hooks/useFileCommandForm";

export function FileCommand({
  disabled,
  onRun,
  onChange,
}: {
  disabled: boolean;
  onRun: (command: SecretFileCommand, fifo: boolean) => void;
  onChange: () => void;
}) {
  const id = useId();
  const [fifo, setFifo] = useState(false);
  const fifoAvailable = keyPlatform() !== "windows";
  const useFifo = fifoAvailable && fifo;
  const form = useFileCommandForm(disabled, (command) => onRun(command, useFifo));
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
        <Trans>Run with secret file</Trans>
      </h3>
      <p className="text-muted-foreground" id={`${id}-help`}>
        <Trans>
          Use a trusted command with any supported encrypted format, including whole-file. Enter an
          absolute executable and one literal argument per line; blank lines are ignored. Windows
          requires an explicit .exe path. No shell expansion. These settings are never saved.
        </Trans>
      </p>
      <form.Field name="program">
        {(field) => (
          <div className="flex flex-col gap-2">
            <Label htmlFor={`${id}-program`}>
              <Trans>File command executable</Trans>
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
              <Trans>File command arguments</Trans>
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
                Include {"{}"} in at least one argument. Each occurrence becomes the private file
                path, including inside --config={"{}"}. The executable is never substituted. At most
                16 arguments and 4096 UTF-8 bytes including the executable.
              </Trans>
            </p>
            <FieldError id={`${id}-arguments-error`} errors={field.state.meta.errors} />
          </div>
        )}
      </form.Field>
      {fifoAvailable && (
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor={`${id}-fifo`}>
            <Trans>Use one-read FIFO</Trans>
          </Label>
          <Switch
            id={`${id}-fifo`}
            aria-describedby={`${id}-delivery`}
            checked={useFifo}
            disabled={disabled}
            onCheckedChange={(checked) => {
              onChange();
              setFifo(checked);
            }}
          />
        </div>
      )}
      <p id={`${id}-delivery`} className="text-muted-foreground">
        {useFifo ? (
          <Trans>
            Streams through a private 0600 named pipe in a 0700 directory. No regular plaintext
            file. Read once, sequentially, without seeking or reopening; the pipe name disappears
            when delivery starts. Never opening or closing before delivery completes causes failure.
            Completion requires all bytes written, exit code 0 and directory removal; it does not
            prove consumption.
          </Trans>
        ) : (
          <Trans>
            A private temporary file holds plaintext until the command exits. Windows creates a
            protected ACL granting only your OS user access; filesystems without ACL support are
            refused. Privileged system access remains possible. FIFO is macOS/Linux only.
          </Trans>
        )}
      </p>
      <p className="text-muted-foreground">
        <Trans>
          Pick the encrypted source and working directory, then approve the command, argument
          templates, directory and reference permissions in a native dialog. Reference switches
          apply; recipients and editor settings do not. The source stays unchanged. No inherited
          service token or terminal input/output; output is not shown here.
        </Trans>
      </p>
      <p className="text-muted-foreground">
        <Trans>
          Trust the executable, scripts, libraries and inherited environment: the command can copy
          or transmit secrets. Locking or 30 minutes stops only the direct child and attempts file
          cleanup, including when a FIFO is never opened or drained. Cleanup failure reports an
          error. Temporary-file mode can leave plaintext behind after OS locks, permission changes
          or crashes; removal is not secure erasure. A crash may leave processes and pipe
          directories. Other processes of your OS user can read the plaintext; descendants, open
          descriptors and copies remain. Interactive terminal commands are unsuitable.
        </Trans>
      </p>
      <Button type="submit" variant="outline" className="self-start" disabled={disabled}>
        {useFifo ? <Trans>Run through FIFO…</Trans> : <Trans>Run with temporary file…</Trans>}
      </Button>
    </form>
  );
}
