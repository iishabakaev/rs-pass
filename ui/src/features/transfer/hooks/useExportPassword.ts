import { type FormEvent, useState } from "react";

/** Export password and its repeat; both cleared once `onExport` resolves `true`. */
export function useExportPassword(onExport: (password: string) => Promise<boolean>) {
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  return {
    password,
    repeat,
    setPassword,
    setRepeat,
    mismatch: repeat !== "" && repeat !== password,
    async submit(e: FormEvent) {
      e.preventDefault();
      if (await onExport(password)) {
        setPassword("");
        setRepeat("");
      }
    },
  };
}
