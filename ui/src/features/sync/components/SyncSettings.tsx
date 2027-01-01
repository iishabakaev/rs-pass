import { Trans, useLingui } from "@lingui/react/macro";
import type { ReactNode } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Section } from "@/components/Section";
import { SectionContent } from "@/components/SectionContent";
import { BackendError } from "@/lib/backend";
import { useFolderSources } from "@/lib/folder-sources";
import { isAttached, useSyncVaults } from "../hooks/useSyncVaults";
import { DeviceLogErrors } from "./DeviceLogErrors";
import { OtherDevicesSection } from "./OtherDevicesSection";
import { SyncAttachedPanel } from "./SyncAttachedPanel";
import { SYNC_SETUP_ID, SyncSetup } from "./SyncSetup";
import { VaultSyncRow } from "./VaultSyncRow";

interface SyncSettingsProps {
  /** Offer folder sync (desktop; iCloud Drive on iOS). */
  folder?: boolean;
  /** Join form for this account's vaults from its other devices, composed by the route. */
  getVaults?: ReactNode;
}

function Description({ folder }: { folder: boolean }) {
  const { picker } = useFolderSources();
  if (folder && !picker)
    return (
      <Trans>
        Keeps each vault the same on your other devices: through iCloud Drive, your own rs-pass sync
        server, or directly. Only encrypted data leaves this device. Syncs on unlock and every
        minute.
      </Trans>
    );
  if (folder)
    return (
      <Trans>
        Keeps each vault the same on your other devices: through a folder already synced by iCloud
        Drive, Syncthing or Dropbox, your own rs-pass sync server, or directly. Only encrypted data
        leaves this device. Syncs on unlock, every minute and when a synced folder changes.
      </Trans>
    );
  return (
    <Trans>
      Keeps each vault the same on your other devices: through your own rs-pass sync server or
      directly. Only encrypted data leaves this device. Syncs on unlock and every minute.
    </Trans>
  );
}

/**
 * Where each vault syncs and which devices have it: its own folder, server or direct sync, or
 * nothing. Several vaults: a list with each vault's status, and one setup for the checked ones. A vault
 * attached to a source that is not offered here still shows it, with Detach.
 */
export function SyncSettings({ folder = true, getVaults }: SyncSettingsProps) {
  const sync = useSyncVaults();
  const many = sync.rows.length > 1;
  const single = many ? undefined : sync.rows[0];
  const singleError = single?.status?.last_error
    ? new BackendError(single.status.last_error.code, single.status.last_error.diagnostic)
    : null;
  const setUp = (id: string) => {
    sync.select([id]);
    document.getElementById(SYNC_SETUP_ID)?.scrollIntoView?.({ block: "nearest" });
  };

  return (
    <>
      <Section title={<Trans>Sync</Trans>} description={<Description folder={folder} />}>
        <SectionContent>
          {many && <VaultSyncList sync={sync} onSetup={setUp} />}
          {single && <ErrorText error={single.error ?? singleError} />}
          {single?.status && (
            <DeviceLogErrors
              errors={single.status.device_errors}
              transports={single.status.transport_errors}
            />
          )}
          {single?.status && isAttached(single.status) && (
            <SyncAttachedPanel status={single.status} />
          )}
          {sync.unattached.length > 0 && (
            <SyncSetup
              vaults={sync.unattached}
              selected={sync.selected}
              onSelect={sync.select}
              named={many}
              folder={folder}
              onAttached={sync.attached}
            />
          )}
        </SectionContent>
      </Section>
      <OtherDevicesSection getVaults={getVaults} />
    </>
  );
}

interface VaultSyncListProps {
  sync: ReturnType<typeof useSyncVaults>;
  onSetup: (id: string) => void;
}

function VaultSyncList({ sync, onSetup }: VaultSyncListProps) {
  const { t } = useLingui();
  return (
    <ul aria-label={t`Vaults`} className="flex flex-col gap-2">
      {sync.rows.map((row) => (
        <VaultSyncRow
          key={row.vault.id}
          row={row}
          open={sync.open.has(row.vault.id)}
          onToggle={() => sync.toggle(row.vault.id)}
          onSetup={() => onSetup(row.vault.id)}
        />
      ))}
    </ul>
  );
}
