import { Trans } from "@lingui/react/macro";
import { FolderOpenIcon } from "lucide-react";
import type { ReactNode } from "react";
import { ErrorText } from "@/components/ErrorText";
import { IcloudButton } from "@/components/IcloudButton";
import { Button } from "@/components/ui/button";
import { useFolderSources } from "@/lib/folder-sources";
import { useJoinSharedFolder } from "../api/sharing";
import { JoinedVaults } from "./JoinedVaults";
import { JoinServerForm } from "./JoinServerForm";
import { JoinTabs } from "./JoinTabs";

interface JoinOwnVaultsFormProps {
  /** Offer the synced folder (desktop and Android; iCloud Drive on iOS). */
  folder?: boolean;
  /** Pairing with another device of this account. */
  direct?: ReactNode;
}

/** Settings → Sync: vaults of this account that another of its devices has and this one lacks.
 * Same join as for shared vaults; a folder also brings vaults shared with this account. */
export function JoinOwnVaultsForm({ folder = true, direct }: JoinOwnVaultsFormProps) {
  const join = useJoinSharedFolder();
  const sources = useFolderSources();
  const pending = join.isPending;
  const folderTab = folder && {
    label: sources.picker ? <Trans>Folder</Trans> : "iCloud",
    pane: (
      <>
        <p className="text-xs text-muted-foreground">
          <Trans>Every vault of yours in the folder joins at once.</Trans>
        </p>
        <div className="flex flex-wrap gap-2">
          {sources.icloud && (
            <IcloudButton
              variant="outline"
              disabled={pending}
              onClick={() => join.mutate("icloud")}
            />
          )}
          {sources.picker && (
            <Button variant="outline" disabled={pending} onClick={() => join.mutate("folder")}>
              <FolderOpenIcon />
              <Trans>Choose sync folder…</Trans>
            </Button>
          )}
        </div>
      </>
    ),
  };
  return (
    <div className="flex flex-col gap-2">
      <JoinTabs
        folder={folderTab || undefined}
        server={<JoinServerForm />}
        direct={direct}
        onTabChange={() => join.reset()}
      />
      <ErrorText error={join.error} />
      <JoinedVaults result={join.data} />
    </div>
  );
}
