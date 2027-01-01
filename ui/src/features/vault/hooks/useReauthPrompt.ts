import { type FormEvent, useEffect, useState } from "react";
import { backend } from "@/lib/backend";
import { useReauth } from "@/lib/reauth";
import { useSecretAction } from "@/lib/secret-action";

/** Opens on Rust's `reauth_required`; the master password is cleared after every attempt. */
export function useReauthPrompt() {
  const { open, close, request } = useReauth();
  useEffect(() => {
    let stop: (() => void) | undefined;
    let active = true;
    void backend.onReauthRequired(request).then((unlisten) => {
      if (active) stop = unlisten;
      else unlisten();
    });
    return () => {
      active = false;
      stop?.();
    };
  }, [request]);
  const [password, setPassword] = useState("");
  const reauth = useSecretAction((pw: string) => backend.vaultReauth(pw));
  const dismiss = () => {
    setPassword("");
    reauth.clearError();
    close();
  };

  return {
    open,
    password,
    setPassword,
    pending: reauth.pending,
    error: reauth.error,
    dismiss,
    async submit(e: FormEvent) {
      e.preventDefault();
      const result = await reauth.run(password);
      setPassword("");
      if (result.ok) dismiss();
    },
  };
}
