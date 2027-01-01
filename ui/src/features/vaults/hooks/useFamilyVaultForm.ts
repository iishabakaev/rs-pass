import { useLingui } from "@lingui/react/macro";
import { useAppForm } from "@/components/form/app-form";
import type { VaultSummary } from "@/lib/backend";
import { useAddVault } from "../api/vaults";
import { familyVaultSchema } from "../types/family-vault";

export function useFamilyVaultForm(onCreated: (vault: VaultSummary) => void) {
  const { t } = useLingui();
  const add = useAddVault();
  const form = useAppForm({
    defaultValues: { name: t`Family` },
    validators: { onChange: familyVaultSchema },
    onSubmit: ({ value }) => {
      if (!add.isPending) add.mutate(value.name, { onSuccess: onCreated });
    },
  });
  return { add, form };
}
