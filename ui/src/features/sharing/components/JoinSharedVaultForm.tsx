import { Trans } from "@lingui/react/macro";
import { FolderOpenIcon } from "lucide-react";
import { type ReactNode, useId } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { useFolderSources } from "@/lib/folder-sources";
import { useJoinSharedFolder } from "../api/sharing";
import { JoinedVaults } from "./JoinedVaults";
import { JoinServerForm } from "./JoinServerForm";
import { JoinTabs } from "./JoinTabs";

/** Settings → Vaults: join with this account’s member key; Direct is composed by the route. */
export function JoinSharedVaultForm({ direct }: { direct?: ReactNode }) {
  const id = useId();
  const join = useJoinSharedFolder();
  const { picker } = useFolderSources();
  const folder = picker && {
    label: <Trans>Shared folder</Trans>,
    pane: (
      <>
        <p className="text-xs text-muted-foreground">
          <Trans>Every vault in the folder that was shared with you joins at once.</Trans>
        </p>
        <Button
          variant="outline"
          className="self-start"
          disabled={join.isPending}
          onClick={() => join.mutate("folder")}
        >
          <FolderOpenIcon />
          <Trans>Choose shared folder…</Trans>
        </Button>
      </>
    ),
  };
  return (
    <section aria-labelledby={id} className="flex flex-col gap-2 border-t pt-4">
      <h3 id={id} className="text-sm font-medium">
        <Trans>Join a vault shared with you</Trans>
      </h3>
      <p className="text-sm text-muted-foreground">
        <Trans>
          Once someone shares a vault with your member key (Settings → Account), ask them for the
          sync server address and the vault ID, open the folder you both sync, or ask for a member
          pairing offer for Direct.
        </Trans>
      </p>
      <JoinTabs
        folder={folder || undefined}
        server={<JoinServerForm />}
        direct={direct}
        onTabChange={() => join.reset()}
      />
      <ErrorText error={join.error} />
      <JoinedVaults result={join.data} />
    </section>
  );
}
