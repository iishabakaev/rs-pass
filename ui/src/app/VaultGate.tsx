import type { ReactNode } from "react";
import { ErrorText } from "@/components/ErrorText";
import { useVaultStatus } from "@/features/vault/api/status";
import { FirstRun } from "./FirstRun";
import { LockScreen } from "./LockScreen";

/** Renders vault setup or unlock until the vault is unlocked. */
export function VaultGate({ children }: { children: ReactNode }) {
  const { data: status, error } = useVaultStatus();
  if (status === "unlocked") return children;

  return (
    <main className="flex min-h-dvh items-center justify-center bg-muted/40 pr-[max(1rem,env(safe-area-inset-right))] pl-[max(1rem,env(safe-area-inset-left))] pt-[max(1.5rem,env(safe-area-inset-top))] pb-[max(1.5rem,env(safe-area-inset-bottom))] md:p-6">
      {error ? (
        <ErrorText error={error} />
      ) : status === "uninitialized" ? (
        <FirstRun />
      ) : status === "locked" ? (
        <LockScreen />
      ) : null}
    </main>
  );
}
