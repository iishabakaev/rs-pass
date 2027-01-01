import { Outlet, useRouterState } from "@tanstack/react-router";
import { useLockedEvent } from "@/features/vault/hooks/useLockVault";
import { AppShell } from "./AppShell";
import { QuickLayout } from "./QuickLayout";
import { SshAgentEvents } from "./SshAgentEvents";
import { VaultGate } from "./VaultGate";
import { WidgetGeneratorEvents } from "./WidgetGeneratorEvents";

export function RootLayout() {
  const quick = useRouterState({ select: (s) => s.location.pathname === "/quick" });
  useLockedEvent();
  if (quick) {
    return (
      <QuickLayout>
        <Outlet />
      </QuickLayout>
    );
  }
  return (
    <>
      <VaultGate>
        <AppShell>
          <Outlet />
        </AppShell>
      </VaultGate>
      <SshAgentEvents />
      <WidgetGeneratorEvents />
    </>
  );
}
