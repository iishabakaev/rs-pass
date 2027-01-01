import { Trans, useLingui } from "@lingui/react/macro";
import { FolderSyncIcon } from "lucide-react";
import { ErrorText } from "@/components/ErrorText";
import { IcloudButton } from "@/components/IcloudButton";
import { Button } from "@/components/ui/button";
import type { SyncVaultError, VaultSummary } from "@/lib/backend";
import { BackendError } from "@/lib/backend";
import { errorMessage } from "@/lib/backend-errors";
import { useFolderSources } from "@/lib/folder-sources";
import { useSyncSetupAttach } from "../hooks/useSyncSetupAttach";
import { P2pSettingsForm } from "./P2pSettingsForm";
import { ServerAttachForm } from "./ServerAttachForm";
import { type Transport, TransportTabs } from "./TransportTabs";
import { VaultChecklist } from "./VaultChecklist";

export const SYNC_SETUP_ID = "sync-setup";

interface SyncSetupProps {
  /** Vaults that sync nowhere yet. */
  vaults: VaultSummary[];
  selected: string[];
  onSelect?: (ids: string[]) => void;
  configured?: Transport[];
  /** The account has several vaults: name what is set up. */
  named: boolean;
  /** Offer folder sync (a picker on desktop and Android, iCloud Drive on macOS and iOS). */
  folder: boolean;
  onAttached: (ids: string[]) => void;
}

/** One transport for every selected vault: Folder | Server | Direct tabs, one pane each. */
export function SyncSetup(props: SyncSetupProps) {
  const { vaults, selected, onSelect, named, folder, onAttached, configured } = props;
  const { attach, failed, run, quiet } = useSyncSetupAttach(selected, onAttached);
  const sources = useFolderSources();
  const none = selected.length === 0;
  const name = vaults.length === 1 ? vaults[0]?.name : undefined;

  return (
    <section
      id={configured ? undefined : SYNC_SETUP_ID}
      className="flex scroll-mt-4 flex-col gap-4"
    >
      {named && (
        <h3 className="text-sm font-medium">
          {name ? <Trans>Set up sync for {name}</Trans> : <Trans>Set up sync</Trans>}
        </h3>
      )}
      {onSelect && vaults.length > 1 && (
        <VaultChecklist vaults={vaults} selected={selected} onChange={onSelect} />
      )}
      <ErrorText error={attach.error} />
      <AttachFailures failed={failed} vaults={vaults} />
      <TransportTabs
        folder={folder}
        configured={configured}
        panes={{
          folder: (
            <div className="flex flex-wrap gap-2">
              {sources.icloud && (
                <IcloudButton
                  disabled={none || attach.isPending}
                  onClick={() => quiet({ kind: "icloud" })}
                />
              )}
              {sources.picker && (
                <Button
                  variant={sources.icloud ? "outline" : "default"}
                  disabled={none || attach.isPending}
                  onClick={() => quiet({ kind: "folder" })}
                >
                  <FolderSyncIcon />
                  <Trans>Choose sync folder…</Trans>
                </Button>
              )}
            </div>
          ),
          server: (
            <ServerAttachForm
              disabled={none}
              pending={attach.isPending}
              onSubmit={(url, token) =>
                run({ kind: "server", url, registration_token: token.trim() || null })
              }
            />
          ),
          direct: (
            <P2pSettingsForm
              disabled={none}
              pending={attach.isPending}
              onSubmit={(choice) => quiet({ kind: "p2p", ...choice })}
            />
          ),
        }}
      />
    </section>
  );
}

function AttachFailures({ failed, vaults }: { failed: SyncVaultError[]; vaults: VaultSummary[] }) {
  const { t, i18n } = useLingui();
  const nameOf = (id: string) => vaults.find((v) => v.id === id)?.name ?? id;
  return failed.map((f) => {
    const vault = nameOf(f.vault);
    const error = new BackendError(f.error.code, f.error.diagnostic);
    const reason = i18n._(errorMessage(error));
    return (
      <ErrorText key={f.vault} error={error} message={t`Not set up for ${vault}: ${reason}`} />
    );
  });
}
