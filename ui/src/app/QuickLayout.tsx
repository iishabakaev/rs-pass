import { Trans } from "@lingui/react/macro";
import { useQueryClient } from "@tanstack/react-query";
import { type ReactNode, useEffect } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { useQuickPresentation } from "@/features/items/quick/hooks/useQuickPresentation";
import { useQuickShown } from "@/features/items/quick/hooks/useQuickShown";
import { useVaultStatus } from "@/features/vault/api/status";
import { ReauthDialog } from "@/features/vault/components/ReauthDialog";
import { backend } from "@/lib/backend";
import { AutoLock } from "./AutoLock";
import { LockScreen } from "./LockScreen";
import { SyncEvents } from "./SyncEvents";

/**
 * Quick Access window (`/quick`): unlock or the search, no navigation. Escape hides it. Each
 * show refetches everything: the main window may have unlocked, locked or changed items.
 */
export function QuickLayout({ children }: { children: ReactNode }) {
  const presented = useQuickPresentation();
  return presented ? <PresentedQuickLayout>{children}</PresentedQuickLayout> : null;
}

function PresentedQuickLayout({ children }: { children: ReactNode }) {
  const client = useQueryClient();
  const { data: status, error } = useVaultStatus();
  useQuickShown(() => void client.invalidateQueries());
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !e.defaultPrevented && !e.isComposing) void backend.quickHide();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <div className="flex h-dvh flex-col overflow-hidden bg-background">
      <AutoLock />
      <SyncEvents />
      <ReauthDialog />
      {status === "unlocked" ? (
        children
      ) : (
        <main className="flex flex-1 items-center justify-center overflow-y-auto p-4">
          {error ? (
            <ErrorText error={error} />
          ) : status === "locked" ? (
            <LockScreen />
          ) : status === "uninitialized" ? (
            <div className="flex flex-col items-center gap-3 text-center">
              <p className="text-sm text-muted-foreground">
                <Trans>Set up rs-pass in the main window first.</Trans>
              </p>
              <Button onClick={() => void backend.quickOpenMain()}>
                <Trans>Open rs-pass</Trans>
              </Button>
            </div>
          ) : null}
        </main>
      )}
    </div>
  );
}
