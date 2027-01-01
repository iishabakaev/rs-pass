import type { ReactNode } from "react";
import { RekeyedBanner } from "@/features/account/components/RekeyedBanner";
import { TotpSetupDialog } from "@/features/totp/components/TotpSetupDialog";
import { ReauthDialog } from "@/features/vault/components/ReauthDialog";
import { useWideLayout } from "@/lib/wide-layout";
import { AppShortcuts } from "./AppShortcuts";
import { AutoLock } from "./AutoLock";
import { CredentialExchangeEvents } from "./CredentialExchangeEvents";
import { ImportDropEvents } from "./ImportDropEvents";
import { QuickHiddenEvents } from "./QuickHiddenEvents";
import { RailNav } from "./RailNav";
import { SyncEvents } from "./SyncEvents";
import { TabBar } from "./TabBar";
import { TopBar } from "./TopBar";

/** Wide: left rail. Narrow (< md): top bar with Lock, bottom tab bar. Safe-area insets for
 * edge-to-edge phones. */
export function AppShell({ children }: { children: ReactNode }) {
  const wide = useWideLayout();
  return (
    <div className="flex h-dvh flex-col pt-[env(safe-area-inset-top)] pr-[env(safe-area-inset-right)] pl-[env(safe-area-inset-left)] md:flex-row md:pb-[env(safe-area-inset-bottom)]">
      <AutoLock />
      <AppShortcuts />
      <SyncEvents />
      <ImportDropEvents />
      <CredentialExchangeEvents />
      <QuickHiddenEvents />
      <ReauthDialog />
      <TotpSetupDialog />
      {wide ? <RailNav /> : <TopBar />}
      <main className="flex min-h-0 min-w-0 flex-1 flex-col">
        <RekeyedBanner />
        <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>
      </main>
      {!wide && <TabBar />}
    </div>
  );
}
