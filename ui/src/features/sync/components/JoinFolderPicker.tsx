import { Trans } from "@lingui/react/macro";
import { FolderOpenIcon } from "lucide-react";
import { ErrorText } from "@/components/ErrorText";
import { IcloudButton } from "@/components/IcloudButton";
import { Button } from "@/components/ui/button";
import { backend } from "@/lib/backend";
import { useFolderSources } from "@/lib/folder-sources";
import { useSecretAction } from "@/lib/secret-action";

/** Native folder picker or iCloud Drive for joining; Rust keeps the path for `syncJoin`. */
export function JoinFolderPicker({
  folder,
  onPicked,
}: {
  folder: string | null;
  onPicked: (folder: string) => void;
}) {
  const sources = useFolderSources();
  const pick = useSecretAction((icloud: boolean) =>
    icloud ? backend.syncJoinIcloud() : backend.syncJoinPick(),
  );
  const choose = async (icloud: boolean) => {
    const picked = await pick.run(icloud);
    if (picked.ok && picked.value) onPicked(picked.value);
  };
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap gap-2">
        {sources.icloud && (
          <IcloudButton variant="outline" disabled={pick.pending} onClick={() => choose(true)} />
        )}
        {sources.picker && (
          <Button
            type="button"
            variant="outline"
            disabled={pick.pending}
            onClick={() => choose(false)}
          >
            <FolderOpenIcon />
            <Trans>Choose sync folder…</Trans>
          </Button>
        )}
      </div>
      {folder && <p className="font-mono text-xs break-all text-muted-foreground">{folder}</p>}
      <ErrorText error={pick.error} />
    </div>
  );
}
