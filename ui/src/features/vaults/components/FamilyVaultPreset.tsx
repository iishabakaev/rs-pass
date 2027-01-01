import { Trans } from "@lingui/react/macro";
import { UsersIcon } from "lucide-react";
import { useId, useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { FieldError } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { VaultSummary } from "@/lib/backend";
import { useFamilyVaultForm } from "../hooks/useFamilyVaultForm";

/** A separate empty vault, followed by the normal, individually verified invitations. */
export function FamilyVaultPreset({ onCreated }: { onCreated: (vault: VaultSummary) => void }) {
  const [expanded, setExpanded] = useState(false);
  return expanded ? (
    <FamilyVaultForm
      onCancel={() => setExpanded(false)}
      onCreated={(vault) => {
        setExpanded(false);
        onCreated(vault);
      }}
    />
  ) : (
    <Button variant="outline" className="self-start" onClick={() => setExpanded(true)}>
      <UsersIcon />
      <Trans>Create a family vault…</Trans>
    </Button>
  );
}

function FamilyVaultForm({
  onCancel,
  onCreated,
}: {
  onCancel: () => void;
  onCreated: (vault: VaultSummary) => void;
}) {
  const id = useId();
  const { add, form } = useFamilyVaultForm(onCreated);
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
        <Trans>Create a family vault</Trans>
      </h3>
      <p className="text-sm text-muted-foreground" id={`${id}-hint`}>
        <Trans>
          Start with a separate empty vault. Your personal items stay private. You become its owner;
          invite each person next, as an editor by default, after comparing safety numbers.
        </Trans>
      </p>
      <form.Field name="name">
        {(field) => (
          <div className="flex flex-col gap-2">
            <Label htmlFor={`${id}-name`}>
              <Trans>Family vault name</Trans>
            </Label>
            <Input
              id={`${id}-name`}
              aria-describedby={`${id}-hint ${id}-error`}
              autoComplete="off"
              value={field.state.value}
              disabled={add.isPending}
              onBlur={field.handleBlur}
              onChange={(event) => field.handleChange(event.target.value)}
              aria-invalid={field.state.meta.errors.length > 0}
            />
            <FieldError id={`${id}-error`} errors={field.state.meta.errors} />
          </div>
        )}
      </form.Field>
      <p className="text-sm text-muted-foreground">
        <Trans>
          Set up a shared folder or server in Settings → Sync that everyone can reach. Closing
          Sharing after creation keeps the vault; you can invite people later.
        </Trans>
      </p>
      <ErrorText error={add.error} />
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={add.isPending}>
          <Trans>Create and invite</Trans>
        </Button>
        <Button type="button" variant="ghost" disabled={add.isPending} onClick={onCancel}>
          <Trans>Cancel</Trans>
        </Button>
      </div>
    </form>
  );
}
