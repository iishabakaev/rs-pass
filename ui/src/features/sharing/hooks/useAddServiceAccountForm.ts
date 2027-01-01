import { useState } from "react";
import type { MemberRole } from "@/lib/backend";
import { useAddServiceAccount } from "../api/service";

/** Pasted token of an existing service account; `close` clears it and the new token. */
export function useAddServiceAccountForm(vault: string, onOpenChange: (open: boolean) => void) {
  const add = useAddServiceAccount(vault);
  const [token, setToken] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState<MemberRole>("viewer");
  const [password, setPassword] = useState("");
  const close = () => {
    setToken("");
    setName("");
    setRole("viewer");
    setPassword("");
    add.reset();
    onOpenChange(false);
  };
  return {
    add,
    token,
    setToken,
    name,
    setName,
    role,
    setRole,
    password,
    setPassword,
    close,
    submit: () => add.mutate({ token, name, role, password }),
  };
}

export type AddServiceAccountForm = ReturnType<typeof useAddServiceAccountForm>;
