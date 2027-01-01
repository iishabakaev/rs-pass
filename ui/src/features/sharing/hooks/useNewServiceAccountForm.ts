import { useState } from "react";
import type { MemberRole } from "@/lib/backend";
import { useVaultList } from "@/lib/vaults";
import { useCreateServiceAccount } from "../api/service";

/** Draft of a new service account; `close` clears it and the shown token. */
export function useNewServiceAccountForm(vault: string, onOpenChange: (open: boolean) => void) {
  const create = useCreateServiceAccount(vault);
  const [name, setName] = useState("");
  const [role, setRole] = useState<MemberRole>("viewer");
  const [also, setAlso] = useState<string[]>([]);
  const [password, setPassword] = useState("");
  const others = useVaultList().filter(
    (v) => v.id !== vault && !v.personal && v.role === "owner" && !v.archived,
  );
  const close = () => {
    setName("");
    setRole("viewer");
    setAlso([]);
    setPassword("");
    create.reset();
    onOpenChange(false);
  };
  return {
    create,
    name,
    setName,
    role,
    setRole,
    also,
    toggle: (other: string, on: boolean) =>
      setAlso((all) => (on ? [...all, other] : all.filter((v) => v !== other))),
    password,
    setPassword,
    others,
    close,
    submit: () => create.mutate({ name, role, also, password }),
  };
}

export type NewServiceAccountForm = ReturnType<typeof useNewServiceAccountForm>;
