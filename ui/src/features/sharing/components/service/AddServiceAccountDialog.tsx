import { Trans, useLingui } from "@lingui/react/macro";
import { useId } from "react";
import { ErrorText } from "@/components/ErrorText";
import { MasterPasswordInput } from "@/components/MasterPasswordInput";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import {
  type AddServiceAccountForm,
  useAddServiceAccountForm,
} from "../../hooks/useAddServiceAccountForm";
import { RoleSelect } from "../RoleSelect";
import { TokenOnceDialog } from "./TokenOnceDialog";

interface Props {
  vault: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

/** An existing service account (its token) gets this vault too; its token changes. */
export function AddServiceAccountDialog({ vault, open, onOpenChange }: Props) {
  const id = useId();
  const form = useAddServiceAccountForm(vault, onOpenChange);
  return (
    <TokenOnceDialog
      open={open}
      onOpenChange={onOpenChange}
      token={form.add.data}
      onClose={form.close}
      title={<Trans>Add a service account</Trans>}
      description={
        <Trans>
          Paste the token of a service account from another vault. It gets this vault too, and a new
          token that lists both: replace the old one where it is used.
        </Trans>
      }
    >
      <AddServiceAccountFields id={id} form={form} />
    </TokenOnceDialog>
  );
}

function AddServiceAccountFields({ id, form }: { id: string; form: AddServiceAccountForm }) {
  const { add, token, role, password } = form;
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        form.submit();
      }}
    >
      <PastedToken id={id} form={form} />
      <NameInVault id={id} form={form} />
      <div className="flex items-center gap-2">
        <Label id={`${id}-role`}>
          <Trans>Role</Trans>
        </Label>
        <RoleSelect aria-labelledby={`${id}-role`} value={role} onChange={form.setRole} />
      </div>
      <MasterPasswordInput value={password} onChange={form.setPassword} />
      <ErrorText error={add.error} />
      <Button
        type="submit"
        className="self-end"
        disabled={!token.trim() || !password || add.isPending}
      >
        <Trans>Add</Trans>
      </Button>
    </form>
  );
}

function PastedToken({ id, form }: { id: string; form: AddServiceAccountForm }) {
  const { t } = useLingui();
  return (
    <div className="flex flex-col gap-2">
      <Label htmlFor={`${id}-token`}>{t`Token`}</Label>
      <Textarea
        id={`${id}-token`}
        className="font-mono break-all"
        rows={3}
        autoComplete="off"
        spellCheck={false}
        placeholder="rsst1-…"
        value={form.token}
        onChange={(e) => form.setToken(e.target.value)}
      />
    </div>
  );
}

function NameInVault({ id, form }: { id: string; form: AddServiceAccountForm }) {
  const { t } = useLingui();
  return (
    <div className="flex flex-col gap-2">
      <Label htmlFor={`${id}-name`}>{t`Name in this vault`}</Label>
      <Input
        id={`${id}-name`}
        aria-describedby={`${id}-name-hint`}
        value={form.name}
        maxLength={64}
        autoComplete="off"
        onChange={(e) => form.setName(e.target.value)}
      />
      <p id={`${id}-name-hint`} className="text-xs text-muted-foreground">
        <Trans>Empty: the name it was created with.</Trans>
      </p>
    </div>
  );
}
