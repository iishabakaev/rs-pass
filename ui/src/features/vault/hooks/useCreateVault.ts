import { useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { useAppForm } from "@/components/form/app-form";
import { backend, type EmergencyKit } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";
import { setVaultStatus } from "../api/status";
import { createVaultSchema } from "../types/schemas";

/** Create form, then the Emergency Kit of the new vault until `closeKit`. */
export function useCreateVault(onKitShown?: (shown: boolean) => void, onDone?: () => void) {
  const client = useQueryClient();
  const [kit, setKit] = useState<EmergencyKit | null>(null);
  const create = useSecretAction((password: string) => backend.vaultCreate(password));
  const form = useAppForm({
    defaultValues: { password: "", confirm: "" },
    validators: { onChange: createVaultSchema },
    onSubmit: async ({ value, formApi }) => {
      const result = await create.run(value.password);
      if (!result.ok) return;
      formApi.reset();
      setKit(result.value.emergency_kit);
      onKitShown?.(true);
    },
  });

  return {
    form,
    kit,
    error: create.error,
    submit(e: FormEvent) {
      e.preventDefault();
      void form.handleSubmit();
    },
    closeKit() {
      setKit(null);
      onKitShown?.(false);
      if (onDone) onDone();
      else setVaultStatus(client, "unlocked");
    },
  };
}
