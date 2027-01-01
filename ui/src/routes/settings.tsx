import { useLingui } from "@lingui/react/macro";
import { createFileRoute, Link } from "@tanstack/react-router";
import { type ReactNode, useState } from "react";
import { NavBar } from "@/app/NavBar";
import { AccountSettings } from "@/features/account/components/AccountSettings";
import { AgentsSettings } from "@/features/agents/components/AgentsSettings";
import { AutofillSettings } from "@/features/autofill/components/AutofillSettings";
import { LockedSuggestionsSetting } from "@/features/autofill/components/LockedSuggestionsSetting";
import { BiometricSetting } from "@/features/biometric/components/BiometricSetting";
import { ExtensionSettingsCard } from "@/features/browser-extension/components/ExtensionSettingsCard";
import { HardwareKeySetting } from "@/features/hardware-key/components/HardwareKeySetting";
import { QuickShortcutSetting } from "@/features/items/quick/components/QuickShortcutSetting";
import { SecretFilesSettings } from "@/features/secrets/components/SecretFilesSettings";
import { AboutSettings } from "@/features/settings/components/AboutSettings";
import { AppearanceSettings } from "@/features/settings/components/AppearanceSettings";
import { BackToSettings } from "@/features/settings/components/BackToSettings";
import { SecuritySettings } from "@/features/settings/components/SecuritySettings";
import { SettingsPanel } from "@/features/settings/components/SettingsPanel";
import { WebsiteIconsSetting } from "@/features/settings/components/WebsiteIconsSetting";
import {
  type SettingsSection,
  type SettingsSectionId,
  settingsSearchSchema,
} from "@/features/settings/types/section";
import { JoinOwnVaultsForm } from "@/features/sharing/components/JoinOwnVaultsForm";
import { JoinSharedVaultForm } from "@/features/sharing/components/JoinSharedVaultForm";
import { SharingDialog } from "@/features/sharing/components/SharingDialog";
import { SnapshotDialog } from "@/features/sharing/components/SnapshotDialog";
import { SshAgentCard } from "@/features/ssh-agent/components/SshAgentCard";
import { JoinDirectFlow } from "@/features/sync/components/JoinDirectFlow";
import { SyncSettings } from "@/features/sync/components/SyncSettings";
import { EmergencyKitView } from "@/features/vault/components/EmergencyKitView";
import { VaultsSettings } from "@/features/vaults/components/VaultsSettings";
import { useFolderSources } from "@/lib/folder-sources";
import { isMobilePlatform, usePlatform } from "@/lib/platform";
import { ListDensitySetting } from "./-list-density-setting";

export const Route = createFileRoute("/settings")({
  validateSearch: settingsSearchSchema,
  component: SettingsRoute,
});

function Security({ desktop }: { desktop: boolean }) {
  return (
    <SecuritySettings>
      <BiometricSetting />
      {desktop && <HardwareKeySetting />}
      {desktop && <LockedSuggestionsSetting />}
      {/* Quick Access window and its global shortcut: desktop only. */}
      {desktop && (
        <div className="px-4 py-3">
          <QuickShortcutSetting />
        </div>
      )}
    </SecuritySettings>
  );
}

function Appearance({ desktop }: { desktop: boolean }) {
  return (
    <AppearanceSettings>
      {desktop && (
        <>
          <ListDensitySetting />
          <WebsiteIconsSetting />
        </>
      )}
    </AppearanceSettings>
  );
}

function SectionLink({ section, label }: { section: SettingsSectionId; label: ReactNode }) {
  return (
    <Link to="/settings" search={{ section }} className="underline">
      {label}
    </Link>
  );
}

/** Vaults: what the account has and who else uses it. Sync: where each vault syncs and which
 * own devices have it. Each action has one place (desktop.md § Vaults, § Sync). */
function Vaults() {
  const [sharing, setSharing] = useState<string | null>(null);
  return (
    <VaultsSettings
      onFamilyCreated={(vault) => setSharing(vault.id)}
      renderSharing={(vault) => (
        <>
          <SnapshotDialog vault={vault} />
          <SharingDialog
            vault={vault}
            open={sharing === vault.id}
            onOpenChange={(open) => setSharing(open ? vault.id : null)}
          />
        </>
      )}
      joinShared={<JoinSharedVaultForm direct={<JoinDirectFlow mode="member" />} />}
      renderSyncLink={(label) => <SectionLink section="sync" label={label} />}
    />
  );
}

function Sync({ folder }: { folder: boolean }) {
  return (
    <SyncSettings
      folder={folder}
      getVaults={<JoinOwnVaultsForm folder={folder} direct={<JoinDirectFlow mode="account" />} />}
    />
  );
}

/** Phones: Autofill; no SSH agent, AI agents, browser extension, website icons; folder sync only through
 * iCloud Drive on iOS (mobile.md). */
function useSections(): SettingsSection[] {
  const { t } = useLingui();
  const platform = usePlatform();
  const desktop = platform === "desktop";
  const mobile = isMobilePlatform(platform);
  const folder = useFolderSources().offered;
  const kit = (
    <AccountSettings renderKit={(k, done) => <EmergencyKitView kit={k} onDone={done} />} />
  );
  const sections: (SettingsSection | false)[] = [
    { id: "security", label: t`Security`, content: <Security desktop={desktop} /> },
    { id: "appearance", label: t`Appearance`, content: <Appearance desktop={desktop} /> },
    mobile && { id: "autofill", label: t`Autofill`, content: <AutofillSettings /> },
    { id: "account", label: t`Account`, content: kit },
    { id: "vaults", label: t`Vaults`, content: <Vaults /> },
    { id: "sync", label: t`Sync`, content: <Sync folder={folder} /> },
    desktop && { id: "extension", label: t`Browser extension`, content: <ExtensionSettingsCard /> },
    desktop && { id: "ssh", label: t`SSH agent`, content: <SshAgentCard /> },
    desktop && { id: "agents", label: t`AI agents`, content: <AgentsSettings /> },
    desktop && { id: "secrets", label: t`Dev secret files`, content: <SecretFilesSettings /> },
    { id: "about", label: t`About`, content: <AboutSettings /> },
  ];
  return sections.filter((s) => s !== false);
}

/** `?section=` opens one section (deep links: setup checklist, sync conflicts toast). */
function SettingsRoute() {
  const { section } = Route.useSearch();
  const sections = useSections();
  const open = sections.find((s) => s.id === section);
  return (
    <>
      {open && <NavBar start={<BackToSettings />} title={open.label} />}
      <SettingsPanel sections={sections} open={open} />
    </>
  );
}
