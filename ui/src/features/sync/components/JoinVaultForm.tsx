import { Trans } from "@lingui/react/macro";
import { BrandMark } from "@/components/BrandMark";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useFolderSources } from "@/lib/folder-sources";
import { JoinDirectFlow } from "./JoinDirectFlow";
import { JoinWithKeyForm } from "./JoinWithKeyForm";
import { TransportTabs } from "./TransportTabs";

interface JoinVaultFormProps {
  onJoined: () => void;
  /** Offer the synced-folder source (desktop and Android; iCloud Drive on iOS). */
  folder?: boolean;
}

/** First run on another device: open the vault from a synced folder, a sync server, or
 * directly from another device (P2P pairing). */
export function JoinVaultForm({ onJoined, folder = true }: JoinVaultFormProps) {
  const { picker } = useFolderSources();
  return (
    <Card className="w-full max-w-md">
      <CardHeader>
        <BrandMark className="mb-2 size-10" />
        <CardTitle level={1}>
          <Trans>Join existing vault</Trans>
        </CardTitle>
        <CardDescription>
          {folder && !picker ? (
            <Trans>
              Choose iCloud Drive or the sync server set up on your other device, then enter the
              master password and the Secret Key from your Emergency Kit. Or pair directly with a
              device that offers it.
            </Trans>
          ) : folder ? (
            <Trans>
              Choose the sync folder or server set up on your other device, then enter the master
              password and the Secret Key from your Emergency Kit. Or pair directly with a device
              that offers it.
            </Trans>
          ) : (
            <Trans>
              Enter the sync server set up on your other device, the master password and the Secret
              Key from your Emergency Kit. Or pair directly with a device that offers it.
            </Trans>
          )}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <TransportTabs
          folder={folder}
          panes={{
            folder: <JoinWithKeyForm source="folder" onJoined={onJoined} />,
            server: <JoinWithKeyForm source="server" onJoined={onJoined} />,
            direct: <JoinDirectFlow onJoined={onJoined} />,
          }}
        />
      </CardContent>
    </Card>
  );
}
