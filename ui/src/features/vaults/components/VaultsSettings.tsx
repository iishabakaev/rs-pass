import { Trans } from "@lingui/react/macro";
import type { ReactNode } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Section } from "@/components/Section";
import { SectionContent } from "@/components/SectionContent";
import type { VaultSummary } from "@/lib/backend";
import { isMobilePlatform, usePlatform } from "@/lib/platform";
import { useVaultList, useVaults } from "@/lib/vaults";
import { AddVaultForm } from "./AddVaultForm";
import { BackupVaultButton } from "./BackupVaultButton";
import { FamilyVaultPreset } from "./FamilyVaultPreset";
import { HumanActivityButton } from "./HumanActivityButton";
import { RestoreBackup } from "./RestoreBackup";
import { TravelMode } from "./TravelMode";
import { VaultRow } from "./VaultRow";

interface VaultsSettingsProps {
  /** Per vault: members and invites. */
  renderSharing?: (vault: VaultSummary) => ReactNode;
  /** Open the existing sharing flow after the family preset creates a vault. */
  onFamilyCreated?: (vault: VaultSummary) => void;
  /** Join a vault someone shared with this account. */
  joinShared?: ReactNode;
  /** Link to Settings → Sync, composed by the route (no router in this feature). */
  renderSyncLink?: (label: ReactNode) => ReactNode;
}

/** Settings → Vaults: the account's vaults and who else may use them. Where they sync: Sync. */
export function VaultsSettings({
  renderSharing,
  onFamilyCreated,
  joinShared,
  renderSyncLink = (l) => l,
}: VaultsSettingsProps) {
  const syncLink = renderSyncLink(<Trans>Settings → Sync</Trans>);
  const { error } = useVaults();
  const vaults = useVaultList();
  // Backups are files picked on desktop; phones restore through sync.
  const files = !isMobilePlatform(usePlatform());
  return (
    <Section
      title={<Trans>Vaults</Trans>}
      description={
        <Trans>
          Keep items apart, for example personal and work. Share a vault to give the people you
          share with their own access. All vaults open with your master password and Secret Key;
          names stay on this device. Where each vault syncs and which of your devices have it:{" "}
          {syncLink}.
        </Trans>
      }
    >
      <SectionContent>
        <ErrorText error={error} />
        <ul className="divide-y">
          {vaults.map((v) => (
            <VaultRow
              key={v.id}
              vault={v}
              sharing={
                <>
                  {files && <BackupVaultButton id={v.id} name={v.name} />}
                  {v.role === "owner" && <HumanActivityButton id={v.id} name={v.name} />}
                  {renderSharing?.(v)}
                </>
              }
            />
          ))}
        </ul>
        <AddVaultForm />
        {onFamilyCreated && <FamilyVaultPreset onCreated={onFamilyCreated} />}
        {files && <RestoreBackup />}
        {joinShared}
        <TravelMode vaults={vaults} />
      </SectionContent>
    </Section>
  );
}
