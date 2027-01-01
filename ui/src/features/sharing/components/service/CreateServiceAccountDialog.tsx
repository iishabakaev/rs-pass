import { Trans, useLingui } from "@lingui/react/macro";
import { useId } from "react";
import { ErrorText } from "@/components/ErrorText";
import { MasterPasswordInput } from "@/components/MasterPasswordInput";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  type NewServiceAccountForm,
  useNewServiceAccountForm,
} from "../../hooks/useNewServiceAccountForm";
import { RoleSelect } from "../RoleSelect";
import { TokenOnceDialog } from "./TokenOnceDialog";

interface Props {
  vault: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

/** Name, role, more vaults, master password; then the token, once. */
export function CreateServiceAccountDialog({ vault, open, onOpenChange }: Props) {
  const id = useId();
  const form = useNewServiceAccountForm(vault, onOpenChange);
  return (
    <TokenOnceDialog
      open={open}
      onOpenChange={onOpenChange}
      token={form.create.data}
      onClose={form.close}
      title={<Trans>New service account</Trans>}
      description={
        <Trans>
          For machines (CI, Kubernetes): reads this vault with its own token, and its reads show in
          the access log.
        </Trans>
      }
    >
      <NewServiceAccountFields id={id} form={form} />
    </TokenOnceDialog>
  );
}

function NewServiceAccountFields({ id, form }: { id: string; form: NewServiceAccountForm }) {
  const { t } = useLingui();
  const { create, name, role, password } = form;
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        form.submit();
      }}
    >
      <div className="flex flex-col gap-2">
        <Label htmlFor={`${id}-name`}>{t`Name`}</Label>
        <Input
          id={`${id}-name`}
          value={name}
          maxLength={64}
          autoComplete="off"
          onChange={(e) => form.setName(e.target.value)}
        />
      </div>
      <div className="flex items-center gap-2">
        <Label id={`${id}-role`}>
          <Trans>Role</Trans>
        </Label>
        <RoleSelect aria-labelledby={`${id}-role`} value={role} onChange={form.setRole} />
      </div>
      {form.others.length > 0 && <AlsoVaults form={form} />}
      <MasterPasswordInput value={password} onChange={form.setPassword} />
      <ErrorText error={create.error} />
      <Button
        type="submit"
        className="self-end"
        disabled={!name.trim() || !password || create.isPending}
      >
        <Trans>Create</Trans>
      </Button>
    </form>
  );
}

function AlsoVaults({ form }: { form: NewServiceAccountForm }) {
  return (
    <fieldset className="flex flex-col gap-2">
      <legend className="mb-1 text-sm font-medium">
        <Trans>Also give it these vaults</Trans>
      </legend>
      {form.others.map((v) => (
        <Label key={v.id} className="flex items-center gap-2 font-normal">
          <Checkbox
            checked={form.also.includes(v.id)}
            onCheckedChange={(on) => form.toggle(v.id, on)}
          />
          {v.name}
        </Label>
      ))}
    </fieldset>
  );
}
