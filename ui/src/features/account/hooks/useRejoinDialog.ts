import { type FormEvent, useState } from "react";
import type { RejoinResult } from "@/lib/backend";
import { normalizeSecretKey } from "@/lib/secret-key";
import { useRejoin } from "../api/account";
import { useRekeyedStore } from "../stores/rekeyed";

export function useRejoinDialog() {
  const rejoin = useRejoin();
  const setRekeyed = useRekeyedStore((s) => s.setRekeyed);
  const [open, setOpen] = useState(false);
  const [result, setResult] = useState<RejoinResult | null>(null);
  const finish = () => {
    setResult(null);
    setOpen(false);
    setRekeyed(false);
  };
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (rejoin.pending) return;
    const data = new FormData(e.currentTarget);
    e.currentTarget.reset();
    const joined = await rejoin.run(
      String(data.get("password")),
      normalizeSecretKey(String(data.get("key"))),
    );
    if (!joined.ok) return;
    if (joined.value.waiting.length || joined.value.rescued.length || joined.value.failed.length)
      setResult(joined.value);
    else finish();
  };
  return {
    rejoin,
    open,
    setOpen: (next: boolean) => {
      if (!next) rejoin.clearError();
      setOpen(next);
    },
    result,
    finish,
    submit,
  };
}
