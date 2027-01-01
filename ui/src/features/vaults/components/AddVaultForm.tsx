import { Trans, useLingui } from "@lingui/react/macro";
import { PlusIcon } from "lucide-react";
import { useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useAddVault } from "../api/vaults";

export function AddVaultForm() {
  const { t } = useLingui();
  const add = useAddVault();
  const [name, setName] = useState("");
  return (
    <form
      className="flex flex-col gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        add.mutate(name, { onSuccess: () => setName("") });
      }}
    >
      <Label htmlFor="new-vault-name">{t`New vault name`}</Label>
      <div className="flex gap-2">
        <Input
          id="new-vault-name"
          autoComplete="off"
          maxLength={64}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <Button type="submit" variant="outline" disabled={!name.trim() || add.isPending}>
          <PlusIcon />
          <Trans>Create vault</Trans>
        </Button>
      </div>
      <ErrorText error={add.error} />
    </form>
  );
}
